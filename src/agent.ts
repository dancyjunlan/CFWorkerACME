import {Bindings} from "./index";
import {readConf} from "./db/conf";

const CF_API_BASE = "https://api.cloudflare.com/client/v4";
const PLACEHOLDER_EMAILS = new Set(["account@example.com", "user@example.com", "noreply@example.com"]);

export type CfAuthMode = "bearer" | "global";

export interface CfApiError {
    code?: number;
    message: string;
}

export interface CfApiResponse<T = any> {
    success: boolean;
    result?: T;
    result_info?: {
        page?: number;
        per_page?: number;
        count?: number;
        total_count?: number;
    };
    errors: CfApiError[];
    messages?: any[];
    status?: number;
    authMode?: CfAuthMode;
}

export interface ResolvedZone {
    zoneId: string;
    zoneName: string;
    /** true 表示未通过 /zones 列表校验（例如 Token 仅含 DNS:Edit 权限），通过 DCV_ZONES 兜底 */
    fallback?: boolean;
}

export interface TxtCreateResult {
    success: boolean;
    zoneId: string;
    recordId?: string;
    recordName: string;
    error?: string;
    raw?: CfApiResponse;
}

export interface CfTokenVerifyResult {
    ok: boolean;
    authMode?: CfAuthMode;
    message: string;
    zones: Array<{ id: string; name: string; status: string }>;
}

/**
 * 读取 DCV / Cloudflare 相关配置：Confs → env → ""
 */
async function dcv(env: Bindings, name: "DCV_ZONES" | "DCV_EMAIL" | "DCV_TOKEN" | "DCV_AGENT"): Promise<string> {
    return ((await readConf(env as any, name)) ?? "").trim();
}

/**
 * 判断凭证格式是否像旧版 Cloudflare Global API Key（固定 37 位十六进制字符）。
 * 现代 Cloudflare API Token 通常为 40 位含字母/数字/下划线/短横线的字符串。
 */
export function isLikelyGlobalApiKey(token: string): boolean {
    return /^[a-f0-9]{37}$/i.test(token.trim());
}

/** 判断邮箱是否为真实填写的非占位邮箱 */
function hasRealEmail(email: string): boolean {
    const e = email.trim().toLowerCase();
    return e.length > 0 && e.includes("@") && !PLACEHOLDER_EMAILS.has(e);
}

/** 从 Cloudflare 响应中提取友好错误文本 */
export function formatCfError(resp: CfApiResponse | null | undefined): string {
    if (!resp) return "Cloudflare API 无响应";
    if (Array.isArray(resp.errors) && resp.errors.length > 0) {
        return resp.errors
            .map((e) => (e.code ? `[${e.code}] ${e.message}` : e.message))
            .filter(Boolean)
            .join("; ");
    }
    if (resp.status && resp.status >= 400) {
        return `Cloudflare API 返回 HTTP ${resp.status}`;
    }
    return "Cloudflare API 请求失败";
}

function buildAuthHeaders(mode: CfAuthMode, token: string, email: string, hasBody: boolean): Record<string, string> {
    const headers: Record<string, string> = {};
    if (hasBody) headers["Content-Type"] = "application/json";
    if (mode === "global") {
        headers["X-Auth-Email"] = email;
        headers["X-Auth-Key"] = token;
    } else {
        headers["Authorization"] = `Bearer ${token}`;
    }
    return headers;
}

function isAuthError(resp: CfApiResponse): boolean {
    if (resp.status === 401 || resp.status === 403) return true;
    const authCodes = new Set([6003, 6103, 6111, 9103, 9106, 9109, 10000]);
    if (Array.isArray(resp.errors)) {
        for (const err of resp.errors) {
            if (err.code && authCodes.has(Number(err.code))) return true;
            if (/authentication|invalid request headers|unknown x-auth|invalid access token/i.test(err.message || "")) {
                return true;
            }
        }
    }
    return false;
}

/**
 * 底层 Cloudflare API 请求封装（自动支持 API Token Bearer 与 Global API Key 双模式，带自动回退）。
 */
export async function cfRequest<T = any>(
    env: Bindings,
    method: string,
    path: string,
    bodyObj?: Record<string, any>
): Promise<CfApiResponse<T>> {
    const [token, email] = await Promise.all([
        dcv(env, "DCV_TOKEN"),
        dcv(env, "DCV_EMAIL"),
    ]);

    if (!token) {
        return {
            success: false,
            errors: [{message: "未配置 Cloudflare API Token（DCV_TOKEN）"}],
        };
    }

    const url = path.startsWith("http") ? path : `${CF_API_BASE}${path}`;
    const body = bodyObj !== undefined ? JSON.stringify(bodyObj) : undefined;
    const realEmail = hasRealEmail(email);

    // 优先判断鉴权模式：只有同时满足“37 位 hex”且“填了真实邮箱”才优先 Global Key，其余一律优先 Bearer Token
    const primaryMode: CfAuthMode = (realEmail && isLikelyGlobalApiKey(token)) ? "global" : "bearer";
    const fallbackMode: CfAuthMode | null =
        primaryMode === "global" ? "bearer" : (realEmail ? "global" : null);

    const runOnce = async (mode: CfAuthMode): Promise<CfApiResponse<T>> => {
        const headers = buildAuthHeaders(mode, token, email, body !== undefined);
        const resp = await dnsAPI(method, url, headers, body);
        return {
            success: !!resp?.success,
            result: resp?.result,
            result_info: resp?.result_info,
            errors: Array.isArray(resp?.errors) ? resp.errors : [],
            messages: Array.isArray(resp?.messages) ? resp.messages : [],
            status: resp?._httpStatus,
            authMode: mode,
        };
    };

    const first = await runOnce(primaryMode);
    if (first.success || !fallbackMode || !isAuthError(first)) {
        return first;
    }

    // 鉴权报错时尝试另一种认证头，兼容用户填写习惯差异
    const second = await runOnce(fallbackMode);
    return second.success ? second : first;
}

/** 规范化域名：去通配符前缀、去末尾点、转小写 */
export function normalizeDomain(domain: string): string {
    return String(domain || "")
        .trim()
        .replace(/^\*\./, "")
        .replace(/\.+$/, "")
        .toLowerCase();
}

/** 判断域名是否属于指定 Zone */
export function domainMatchesZone(domain: string, zoneName: string): boolean {
    const d = normalizeDomain(domain);
    const z = normalizeDomain(zoneName);
    if (!d || !z) return false;
    return d === z || d.endsWith("." + z);
}

/**
 * 自动解析目标域名所属的 Cloudflare Zone（方案 B 核心）。
 * 策略：
 *   1. 拉取 Token 可见的 Zone 列表（支持按单次请求缓存复用），做最长后缀匹配；
 *   2. 若账号下 Zone 超过单页 50 条未命中，按域名逐级向上精确查询 `/zones?name=<candidate>`；
 *   3. 若 Token 未授予 Zone:Read 权限但配置了 `DCV_ZONES`，尝试直接校验或兜底返回 `DCV_ZONES`。
 */
export async function resolveZoneForDomain(
    env: Bindings,
    domain: string,
    opts?: {
        zoneListCache?: Array<{ id: string; name: string; status: string }>;
        allowFallbackZoneId?: boolean;
    }
): Promise<{ zone: ResolvedZone | null; error?: string }> {
    const clean = normalizeDomain(domain);
    if (!clean || !clean.includes(".")) {
        return {zone: null, error: `域名格式无效: ${domain}`};
    }

    const pickBestZone = (zones: Array<{ id: string; name: string; status?: string }>): ResolvedZone | null => {
        const matched = zones
            .filter((z) => z && z.id && z.name && domainMatchesZone(clean, z.name))
            .sort((a, b) => {
                // 优先 active 状态，其次按 zone 名最长后缀优先
                const aActive = a.status === "active" ? 1 : 0;
                const bActive = b.status === "active" ? 1 : 0;
                if (aActive !== bActive) return bActive - aActive;
                return b.name.length - a.name.length;
            });
        if (matched.length > 0) {
            return {zoneId: matched[0].id, zoneName: matched[0].name};
        }
        return null;
    };

    // 1) 优先从缓存或 /zones?per_page=50 列表查找
    let listError: string | undefined;
    let listedZones = opts?.zoneListCache;
    let totalCount = 0;

    if (!listedZones) {
        const listResp = await cfRequest<any[]>(env, "GET", "/zones?per_page=50");
        if (listResp.success && Array.isArray(listResp.result)) {
            listedZones = listResp.result.map((z: any) => ({
                id: String(z.id || ""),
                name: String(z.name || ""),
                status: String(z.status || ""),
            }));
            totalCount = Number((listResp as any)?.result_info?.total_count ?? listedZones.length);
        } else {
            listError = formatCfError(listResp);
        }
    }

    if (listedZones && listedZones.length > 0) {
        const best = pickBestZone(listedZones);
        if (best) return {zone: best};
    }

    // 2) 若前 50 个未命中（或账号 Zone 数量多），逐级向上精确按 name 查询
    if (!listError && (!listedZones || listedZones.length >= 50 || totalCount > listedZones.length)) {
        const labels = clean.split(".");
        for (let i = 0; i <= labels.length - 2; i++) {
            const candidate = labels.slice(i).join(".");
            const qResp = await cfRequest<any[]>(
                env, "GET", `/zones?name=${encodeURIComponent(candidate)}`
            );
            if (qResp.success && Array.isArray(qResp.result) && qResp.result.length > 0) {
                const best = pickBestZone(qResp.result);
                if (best) return {zone: best};
            }
        }
    }

    // 3) 兜底检查用户显式配置的 DCV_ZONES
    const configuredZoneId = await dcv(env, "DCV_ZONES");
    if (configuredZoneId) {
        const detailResp = await cfRequest<any>(env, "GET", `/zones/${encodeURIComponent(configuredZoneId)}`);
        if (detailResp.success && detailResp.result?.id && detailResp.result?.name) {
            if (domainMatchesZone(clean, detailResp.result.name)) {
                return {
                    zone: {
                        zoneId: String(detailResp.result.id),
                        zoneName: String(detailResp.result.name),
                    },
                };
            }
            // DCV_ZONES 指向的是其它域名（如 DCV 代理域），不强行当作直连 Zone
            return {
                zone: null,
                error: listError || `域名 ${clean} 未托管在当前 Cloudflare 账号中`,
            };
        }

        // 若 Token 仅授予了 DNS:Edit（无 Zone:Read 权限导致 /zones 返回 403），
        // 且调用方允许兜底使用 DCV_ZONES，则直接用 DCV_ZONES 尝试写 TXT
        if (opts?.allowFallbackZoneId) {
            return {
                zone: {
                    zoneId: configuredZoneId,
                    zoneName: clean,
                    fallback: true,
                },
            };
        }
    }

    return {
        zone: null,
        error: listError || `在 Cloudflare 账号中未找到域名 ${clean} 对应的 Zone`,
    };
}

/**
 * 列出指定 Zone 下的 TXT 记录（可选按完整记录名过滤）
 */
export async function listTxtRecords(
    env: Bindings,
    zoneId: string,
    recordName?: string
): Promise<CfApiResponse<any[]>> {
    if (!zoneId) {
        return {success: false, errors: [{message: "缺少 Cloudflare Zone ID"}]};
    }
    const params = new URLSearchParams({type: "TXT", per_page: "100"});
    if (recordName) params.set("name", recordName);
    return await cfRequest<any[]>(env, "GET", `/zones/${encodeURIComponent(zoneId)}/dns_records?${params.toString()}`);
}

/**
 * 在指定 Zone 下创建一条 TXT 记录。
 * - 自动处理 TTL 60 不被接受时回退 ttl: 1 (Auto)；
 * - 若相同记录已存在（错误码 81057/81058），查询并返回既有记录 ID，视为成功。
 */
export async function createTxtRecord(
    env: Bindings,
    zoneId: string,
    recordName: string,
    content: string,
    comment?: string
): Promise<TxtCreateResult> {
    if (!zoneId) {
        return {success: false, zoneId: "", recordName, error: "缺少 Cloudflare Zone ID"};
    }
    const cleanName = normalizeDomain(recordName);
    const payload: Record<string, any> = {
        type: "TXT",
        name: cleanName,
        content,
        ttl: 60,
    };
    if (comment) payload.comment = comment;

    let resp = await cfRequest<any>(env, "POST", `/zones/${encodeURIComponent(zoneId)}/dns_records`, payload);

    // 某些特殊套餐/配置不接受 ttl=60 时，自动回退 ttl=1 (Auto)
    if (!resp.success && resp.errors.some((e) => /ttl/i.test(e.message || ""))) {
        payload.ttl = 1;
        resp = await cfRequest<any>(env, "POST", `/zones/${encodeURIComponent(zoneId)}/dns_records`, payload);
    }

    if (resp.success && resp.result?.id) {
        return {
            success: true,
            zoneId,
            recordId: String(resp.result.id),
            recordName: String(resp.result.name || cleanName),
            raw: resp,
        };
    }

    // 相同记录已存在：查找其 ID 并按成功处理，避免重试时失败
    const isDuplicate = resp.errors.some(
        (e) => e.code === 81057 || e.code === 81058 || /already exists/i.test(e.message || "")
    );
    if (isDuplicate) {
        const existing = await listTxtRecords(env, zoneId, cleanName);
        if (existing.success && Array.isArray(existing.result)) {
            const stripQuotes = (s: string) => String(s || "").trim().replace(/^"+|"+$/g, "");
            const target = existing.result.find(
                (r: any) => stripQuotes(r.content) === stripQuotes(content)
            );
            if (target?.id) {
                return {
                    success: true,
                    zoneId,
                    recordId: String(target.id),
                    recordName: String(target.name || cleanName),
                    raw: existing,
                };
            }
        }
    }

    return {
        success: false,
        zoneId,
        recordName: cleanName,
        error: formatCfError(resp),
        raw: resp,
    };
}

/**
 * 精准删除指定 Zone 下的单条 DNS 记录（安全判空，404 视为已清理）。
 */
export async function deleteTxtRecord(
    env: Bindings,
    zoneId: string | undefined,
    recordId: string | undefined
): Promise<{ success: boolean; skipped?: boolean; error?: string }> {
    const z = String(zoneId || "").trim();
    const id = String(recordId || "").trim();
    if (!z || !id) {
        return {success: true, skipped: true};
    }
    const resp = await cfRequest<any>(
        env,
        "DELETE",
        `/zones/${encodeURIComponent(z)}/dns_records/${encodeURIComponent(id)}`
    );
    if (resp.success || resp.status === 404 || resp.errors.some((e) => e.code === 81044)) {
        return {success: true};
    }
    return {success: false, error: formatCfError(resp)};
}

/**
 * 后台系统管理页“测试 Cloudflare Token”接口使用：
 * 校验 DCV_TOKEN 是否有效、识别认证方式、并返回可管理的 Zone 列表。
 */
export async function verifyCloudflareToken(env: Bindings): Promise<CfTokenVerifyResult> {
    const token = await dcv(env, "DCV_TOKEN");
    if (!token) {
        return {
            ok: false,
            message: "尚未配置 DCV_TOKEN（Cloudflare API Token）",
            zones: [],
        };
    }

    // 1) 优先列出有权限的 Zones（最直接验证 DNS 管理可用性）
    const zonesResp = await cfRequest<any[]>(env, "GET", "/zones?per_page=50");
    if (zonesResp.success && Array.isArray(zonesResp.result)) {
        const zones = zonesResp.result.map((z: any) => ({
            id: String(z.id || ""),
            name: String(z.name || ""),
            status: String(z.status || ""),
        }));
        const modeLabel = zonesResp.authMode === "global" ? "Global API Key" : "API Token (Bearer)";
        return {
            ok: true,
            authMode: zonesResp.authMode,
            message: zones.length > 0
                ? `验证通过（${modeLabel}），已检测到 ${zones.length} 个 Cloudflare 域名 Zone`
                : `Token 有效（${modeLabel}），但未检测到可访问的 Zone，请检查 Token 的 Zone 权限范围`,
            zones,
        };
    }

    // 2) 若 Token 仅含单 Zone DNS:Edit（无 Zone:Read），尝试用 DCV_ZONES 测试访问 DNS 记录
    const configuredZoneId = await dcv(env, "DCV_ZONES");
    if (configuredZoneId) {
        const dnsResp = await cfRequest<any[]>(
            env, "GET", `/zones/${encodeURIComponent(configuredZoneId)}/dns_records?per_page=1`
        );
        if (dnsResp.success) {
            const modeLabel = dnsResp.authMode === "global" ? "Global API Key" : "API Token (Bearer)";
            return {
                ok: true,
                authMode: dnsResp.authMode,
                message: `验证通过（${modeLabel}，单 Zone 模式：${configuredZoneId}）。提示：如需自动识别账号下所有域名，请为 Token 增加「Zone:Read」权限`,
                zones: [{id: configuredZoneId, name: "(通过 DCV_ZONES 指定)", status: "active"}],
            };
        }
        return {
            ok: false,
            authMode: dnsResp.authMode,
            message: `Cloudflare 认证失败：${formatCfError(dnsResp)}`,
            zones: [],
        };
    }

    // 3) 尝试 /user/tokens/verify 给更具体的提示
    const verifyResp = await cfRequest<any>(env, "GET", "/user/tokens/verify");
    if (verifyResp.success) {
        return {
            ok: false,
            authMode: verifyResp.authMode,
            message: `API Token 本身有效，但无权读取域名 Zone（${formatCfError(zonesResp)}）。请为 Token 添加「Zone → Zone → Read」和「Zone → DNS → Edit」权限`,
            zones: [],
        };
    }

    return {
        ok: false,
        authMode: zonesResp.authMode,
        message: `Cloudflare 认证失败：${formatCfError(zonesResp)}`,
        zones: [],
    };
}

// ============================================================================
// 向后兼容接口（供原有 DCV / cleanDNS 等逻辑安全调用）
// ============================================================================

export async function dnsAdd(env: Bindings, domain_item: any, domain_name: string) {
    const zones = await dcv(env, "DCV_ZONES");
    const res = await createTxtRecord(
        env,
        zones,
        domain_item["auto"],
        domain_item["auth"],
        "DCV-Agent#" + Date.now() + "@" + domain_name
    );
    return res.raw ?? {
        success: res.success,
        result: res.recordId ? {id: res.recordId, name: res.recordName} : null,
        errors: res.error ? [{message: res.error}] : [],
    };
}

export async function dnsDel(env: Bindings, domain_name: string, domain_type: string = "TXT") {
    if (!domain_name) return {success: true, skipped: true};
    const domain_uuid: string = await dnsUID(env, domain_name, domain_type);
    if (!domain_uuid) return {success: true, skipped: true};
    return await uidDel(env, domain_uuid);
}

export async function dnsUID(env: Bindings, domain_name: string, domain_type: string = "TXT") {
    if (!domain_name) return "";
    const domain_list: Record<string, any> = await dnsAll(env);
    if (!domain_list?.success || !Array.isArray(domain_list["result"])) {
        return "";
    }
    const target = normalizeDomain(domain_name);
    for (const domain_item of domain_list["result"]) {
        if (normalizeDomain(domain_item["name"]) === target && domain_item.type == domain_type) {
            return String(domain_item["id"] || "");
        }
    }
    return "";
}

export async function dnsAll(env: Bindings) {
    const zones = await dcv(env, "DCV_ZONES");
    if (!zones) {
        return {success: false, result: [], errors: [{message: "未配置 DCV_ZONES"}]};
    }
    return await cfRequest<any[]>(env, "GET", `/zones/${encodeURIComponent(zones)}/dns_records?per_page=100`);
}

export async function uidDel(env: Bindings, domain_uuid: string) {
    if (!domain_uuid) return {success: true, skipped: true};
    const zones = await dcv(env, "DCV_ZONES");
    if (!zones) {
        return {success: false, errors: [{message: "未配置 DCV_ZONES"}]};
    }
    return await cfRequest<any>(
        env,
        "DELETE",
        `/zones/${encodeURIComponent(zones)}/dns_records/${encodeURIComponent(domain_uuid)}`
    );
}

export async function dnsAPI(
    method: string = "POST",
    url: string,
    header: Record<string, any>,
    body: BodyInit | null | undefined
) {
    try {
        console.log("[cf-dns]", method, url);
        const response = await fetch(url, {
            method: method,
            headers: header,
            body: body,
        });
        const text = await response.text();
        let data: Record<string, any> = {};
        try {
            data = text ? JSON.parse(text) : {};
        } catch {
            data = {
                success: false,
                errors: [{message: text || `HTTP ${response.status}`}],
            };
        }
        data._httpStatus = response.status;
        return data;
    } catch (error: any) {
        console.error("[cf-dns] request failed:", error);
        return {
            success: false,
            errors: [{message: error?.message ? String(error.message) : String(error)}],
        };
    }
}
