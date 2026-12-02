// DNS DoH 查询与过期 ACME TXT 清理 ########################################

import {deleteTxtRecord, dnsAll, listTxtRecords, normalizeDomain, cfRequest} from "./agent";
import {readConf} from "./db/conf";

export interface DnsRecordItem {
    name: string;
    type: number;
    time: number;
    data: string;
}

const DNS_TYPE_MAP: Record<string, number> = {
    A: 1,
    CNAME: 5,
    TXT: 16,
    AAAA: 28,
};

/**
 * 规范化 DoH 返回的记录值：
 * - TXT 记录去除外层双引号并拼接分段（例如 `"part1" "part2"` → `part1part2`）；
 * - CNAME 等域名记录去除末尾 `.` 并统一转小写。
 */
export function normalizeDnsData(raw: string, recordType: string): string {
    const s = String(raw ?? "").trim();
    const upper = recordType.toUpperCase();
    if (upper === "TXT") {
        // RFC 1035 / DoH JSON 中 TXT 可能带双引号或多段引号串
        if (s.startsWith('"') && s.endsWith('"')) {
            const parts: string[] = [];
            const re = /"((?:\\.|[^"\\])*)"/g;
            let m: RegExpExecArray | null;
            while ((m = re.exec(s)) !== null) {
                parts.push(m[1].replace(/\\"/g, '"').replace(/\\\\/g, '\\'));
            }
            if (parts.length > 0) return parts.join("");
            return s.slice(1, -1);
        }
        return s;
    }
    if (upper === "CNAME") {
        return s.replace(/\.+$/, "").toLowerCase();
    }
    return s.endsWith(".") ? s.slice(0, -1) : s;
}

async function fetchDohRecords(
    domain: string,
    record: string,
    server: string
): Promise<DnsRecordItem[] | null> {
    const params = new URLSearchParams({name: domain, type: record});
    const url = `${server}?${params}`;
    try {
        const response = await fetch(url, {
            headers: {
                Accept: "application/dns-json",
            },
        });
        if (!response.ok) {
            console.error(`[queryDNS] ${server} returned HTTP ${response.status} for ${domain} (${record})`);
            return null;
        }
        const data: any = await response.json();
        if (!data || !Array.isArray(data.Answer)) return [];
        const expectedType = DNS_TYPE_MAP[record.toUpperCase()];
        const records: DnsRecordItem[] = [];
        for (const r of data.Answer) {
            if (expectedType && Number(r.type) !== expectedType) continue;
            records.push({
                name: String(r.name || ""),
                type: Number(r.type || 0),
                time: Number(r.TTL || 0),
                data: normalizeDnsData(String(r.data || ""), record),
            });
        }
        return records;
    } catch (error) {
        console.error(`[queryDNS] ${server} failed for ${domain} (${record}):`, error);
        return null;
    }
}

/**
 * 解析域名 DNS 记录（优先 Cloudflare DoH，与 CF DNS 写入秒级同步；失败回退 Google DoH）。
 */
export async function queryDNS(
    domain: string,
    record: string = "TXT",
    server?: string
): Promise<DnsRecordItem[]> {
    const cleanDomain = normalizeDomain(domain);
    const upstreams = server
        ? [server]
        : [
            "https://cloudflare-dns.com/dns-query",
            "https://dns.google/resolve",
        ];

    const merged: DnsRecordItem[] = [];
    const seen = new Set<string>();
    for (const upstream of upstreams) {
        const list = await fetchDohRecords(cleanDomain, record, upstream);
        if (list === null) continue;
        for (const item of list) {
            const key = `${item.type}:${item.data}`;
            if (!seen.has(key)) {
                seen.add(key);
                merged.push(item);
            }
        }
        // 首选上游查到了结果就直接返回，减少不必要的 DoH 子请求
        if (merged.length > 0) return merged;
    }
    return merged;
}

/**
 * 清理超过 7 天的过期 ACME / DCV 临时 TXT 记录。
 * - 自动扫描 Token 可见的所有 Zone（或配置的 DCV_ZONES）；
 * - 清理 comment 为 `CertHub-ACME#...` / `DCV-Agent#...` 或匹配 `DCV_AGENT` 后缀的旧 TXT 记录。
 */
export async function cleanDNS(env: any) {
    const dcvAgent = normalizeDomain((await readConf(env, "DCV_AGENT")) ?? "");
    const dcvZones = ((await readConf(env, "DCV_ZONES")) ?? "").trim();

    const zoneIds = new Set<string>();
    if (dcvZones) zoneIds.add(dcvZones);

    const zonesResp = await cfRequest<any[]>(env, "GET", "/zones?per_page=50");
    if (zonesResp.success && Array.isArray(zonesResp.result)) {
        for (const z of zonesResp.result) {
            if (z?.id) zoneIds.add(String(z.id));
        }
    }

    if (zoneIds.size === 0) {
        const fallback = await dnsAll(env);
        if (!fallback?.success || !Array.isArray(fallback.result)) {
            return {flag: false, text: "未找到可清理的 Cloudflare Zone 或未配置 DCV_TOKEN"};
        }
    }

    let counter = 0;
    const nowDate = Date.now();
    const maxAgeMs = 7 * 24 * 60 * 60 * 1000;

    for (const zoneId of zoneIds) {
        const listResp = await listTxtRecords(env, zoneId);
        if (!listResp.success || !Array.isArray(listResp.result)) continue;
        for (const single of listResp.result) {
            const recName = normalizeDomain(single?.name || "");
            const recComment = String(single?.comment || "");
            const recDate = String(single?.modified_on || single?.created_on || "");
            const recId = String(single?.id || "");
            if (!recId || !recDate) continue;

            const isManagedByComment =
                recComment.startsWith("CertHub-ACME#") || recComment.startsWith("DCV-Agent#");
            const isManagedByDcvAgent =
                !!dcvAgent &&
                recName.endsWith("." + dcvAgent) &&
                /^[a-f0-9]{16}\./i.test(recName);

            if (!isManagedByComment && !isManagedByDcvAgent) continue;

            const numDate = new Date(recDate).getTime();
            if (Number.isFinite(numDate) && Math.abs(nowDate - numDate) >= maxAgeMs) {
                const delRes = await deleteTxtRecord(env, zoneId, recId);
                if (delRes.success) {
                    counter += 1;
                    console.log("[cleanDNS] Deleted expired TXT:", zoneId, recId, recName, recDate);
                }
            }
        }
    }

    return {flag: true, text: `已经清理\`${counter}\`个DNS记录`};
}
