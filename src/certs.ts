import * as acme from 'acme-client';
import {Client} from "acme-client";
import * as saves from './saves';
import * as agent from "./agent";
import * as query from "./query";
import {Bindings} from './index';
import {hmacSHA2} from "./users";
import {readConf} from "./db/conf";
// @ts-ignore - nodejs_compat 下 Cloudflare Workers 提供 crypto 模块
import {generateKeyPairSync} from "crypto";

const acme_url_map: Record<string, any> = {
    "lets-encrypt": acme.directory.letsencrypt.production,
    "google-trust": acme.directory.google.production,
    "bypass-trust": acme.directory.buypass.production,
    "zeroca-trust": acme.directory.zerossl.production,
    "sslcom-trust": "https://acme.ssl.com/sslcom-dv-",
};

const CA_LABEL_MAP: Record<string, string> = {
    "lets-encrypt": "Let's Encrypt",
    "google-trust": "Google Trust Services",
    "bypass-trust": "Buypass",
    "zeroca-trust": "ZeroSSL",
    "sslcom-trust": "SSL.com",
};

function sleep(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

// 错误消息提取 ====================================================================================
// 针对 acme-client / xior 抛出的错误对象，优先抽取 ACME Problem Details 中的友好信息，
// 方便写入订单 text 字段后展示给用户。
export function extractAcmeError(e: any): string {
    if (!e) return "未知错误";
    try {
        // xior / axios 风格：错误对象自带 response.data
        const resp = e.response ?? e?.config?.response;
        const data = resp?.data;
        // 附加的 HTTP / URL 上下文（便于排查）
        const status: any = resp?.status ?? e?.status;
        const statusText: string = resp?.statusText ?? e?.statusText ?? "";
        const url: string = e?.request?.url ?? e?.config?.url ?? resp?.url ?? "";
        const ctxParts: string[] = [];
        if (status) ctxParts.push(`HTTP ${status}${statusText ? " " + statusText : ""}`);
        if (url) ctxParts.push(url);
        const ctx = ctxParts.length ? ` [${ctxParts.join(" @ ")}]` : "";

        if (data) {
            // 1) RFC 8555 Problem Details: { type, detail, status, subproblems }
            if (typeof data === "object") {
                const detail = data.detail || data.Detail || "";
                const type = data.type || data.Type || "";
                const subs: any[] = Array.isArray(data.subproblems) ? data.subproblems : [];
                const subText = subs
                    .map((s) => {
                        const id = s?.identifier?.value ? `[${s.identifier.value}] ` : "";
                        return id + (s?.detail || s?.type || "");
                    })
                    .filter(Boolean)
                    .join("; ");
                const core = [detail, subText].filter(Boolean).join(" | ");
                if (core) return (type ? `${core} (${type})` : core) + ctx;
                if (type) return type + ctx;
                try {
                    const jsonStr = JSON.stringify(data);
                    if (jsonStr && jsonStr !== "{}") return jsonStr + ctx;
                } catch { /* ignore */ }
            }
            // 2) 纯文本响应（典型：Cloudflare 网关返回的 `error code: 525` 等）
            if (typeof data === "string" && data.trim()) {
                const text = data.trim();
                const cfMatch = text.match(/error code:\s*(\d{3,4})/i);
                if (cfMatch) {
                    const code = cfMatch[1];
                    const cfHint: Record<string, string> = {
                        "520": "网关返回空响应",
                        "521": "源站拒绝连接",
                        "522": "源站连接超时",
                        "523": "源站不可达",
                        "524": "源站响应超时",
                        "525": "SSL 握手失败（可在系统管理中配置 LE_DIRECTORY 反代地址或关闭域名的严格 TLS 兼容项）",
                        "526": "源站 SSL 证书无效",
                        "527": "Railgun 连接中断",
                    };
                    const hint = cfHint[code] || "网关错误";
                    return `Cloudflare ${code} ${hint}：${text}${ctx}`;
                }
                return text + ctx;
            }
        }
        // 3) acme-client 的 HTTPError / 普通 Error
        if (e.message) return String(e.message) + ctx;
        // 4) 完全无结构：尽力序列化
        try {
            const s = JSON.stringify(e);
            if (s && s !== "{}") return s + ctx;
        } catch { /* ignore */ }
        return "未知错误" + ctx;
    } catch {
        return e?.message ? String(e.message) : String(e);
    }
}

/**
 * 精准清理单个订单之前在 Cloudflare 上创建的临时 ACME TXT 记录。
 * 只清理保存在 domain_item.cf_zone_id + cf_record_id 中的记录，不误删无关记录。
 */
export async function cleanupOrderDnsRecords(env: Bindings, order_info: any): Promise<any[]> {
    let items: any[] = [];
    try {
        items = JSON.parse(order_info?.list || "[]") || [];
    } catch {
        return [];
    }
    let changed = false;
    for (const item of items) {
        if (item?.cf_zone_id && item?.cf_record_id) {
            try {
                const delRes = await agent.deleteTxtRecord(env, item.cf_zone_id, item.cf_record_id);
                if (delRes.success) {
                    item.cf_record_id = "";
                    changed = true;
                } else {
                    console.error("[cleanupOrderDnsRecords] delete failed:", item?.name, delRes.error);
                }
            } catch (err) {
                console.error("[cleanupOrderDnsRecords] failed:", item?.name, err);
            }
        }
    }
    if (changed && order_info?.uuid) {
        try {
            await saves.updateDB(env.DB_CF, "Apply", {list: JSON.stringify(items)}, {uuid: order_info.uuid});
        } catch (err) {
            console.error("[cleanupOrderDnsRecords] save list failed:", err);
        }
    }
    return items;
}

// 整体处理进程（供 Cron 定时任务与 /tasks/ 调用） =================================================
export async function Processing(env: Bindings) {
    let result: any[] = [];

    // 1) 推进所有未完成订单（排除已失效 -1 与已完成 5）
    const activeOrders: any[] = await saves.selectDB(env.DB_CF, "Apply", {flag: {value: 5, op: "!="}});
    for (const order_info of activeOrders) {
        const flag = Number(order_info?.flag);
        const uuid = String(order_info?.uuid || "");
        if (!uuid || flag < 0) continue;
        try {
            if (flag === 0 || flag === 3 || flag === 4) {
                const stepRes = await processOne(env, uuid);
                result.push({uuid, flag, steps: stepRes});
            } else if (flag === 2) {
                // 若其中存在已手动标记为待验证（flag=3）或全部为 dns-auto 且已配好记录的域名，执行验证推进
                let listItems: any[] = [];
                try {
                    listItems = JSON.parse(order_info.list || "[]") || [];
                } catch { /* ignore */ }
                const hasVerifying = listItems.some((it: any) => Number(it?.flag) === 3);
                if (hasVerifying) {
                    const order_user: any = (await saves.selectDB(
                        env.DB_CF, "Users", {mail: {value: order_info.mail}}
                    ))[0];
                    if (order_user) {
                        const r = await opDomain(env, order_user, order_info, []);
                        result.push({uuid, flag, res: r});
                    }
                }
            }
        } catch (err) {
            console.error(`[Processing] order ${uuid} (flag=${flag}) failed:`, err);
            result.push({uuid, flag, error: extractAcmeError(err)});
        }
    }

    // 2) 自动续期：扫描已签发（flag=5）、开启 auto、且剩余有效期 <= 7 天的 dns-auto 订单
    const signedOrders: any[] = await saves.selectDB(env.DB_CF, "Apply", {flag: {value: 5}});
    const now = Date.now();
    const renewWindowMs = 7 * 24 * 60 * 60 * 1000;
    for (const order_info of signedOrders) {
        const autoRaw = order_info?.auto;
        const autoOn = autoRaw === 1 || autoRaw === true || autoRaw === "1" || autoRaw === "true";
        const nextTs = Number(order_info?.next || 0);
        if (!autoOn || nextTs <= 0 || nextTs - now > renewWindowMs) continue;

        let listItems: any[] = [];
        try {
            listItems = JSON.parse(order_info.list || "[]") || [];
        } catch {
            continue;
        }
        // 仅对全部为 dns-auto 的订单执行无人值守自动续期
        if (listItems.length === 0 || !listItems.every((it: any) => it?.type === "dns-auto")) continue;

        const uuid = String(order_info.uuid);
        try {
            const resetList = listItems.map((it: any) => ({
                ...it,
                flag: 0,
                auth: "",
                text: "",
                cf_record_id: "",
            }));
            await saves.updateDB(env.DB_CF, "Apply", {
                flag: 0,
                data: "",
                list: JSON.stringify(resetList),
                text: "证书即将到期，正在自动续期",
            }, {uuid});
            const stepRes = await processOne(env, uuid);
            result.push({uuid, action: "auto_renew", steps: stepRes});
        } catch (err) {
            console.error(`[Processing] auto_renew ${uuid} failed:`, err);
            result.push({uuid, action: "auto_renew", error: extractAcmeError(err)});
        }
    }

    return result;
}

// 单订单一键推进 ==================================================================================
// 按当前 flag 循环推进状态机，直到进入需要外部介入或自然等待的节点：
// - flag=1  若未推进（例如 CF 配置错误/无权限）则停止，供用户查看错误信息
// - flag=2  需要用户手动配置 DNS/HTTP 验证
// - flag=5  证书签发完成
// - flag=-1 失败
// - 或本轮处理后 flag 未发生变化（例如等待 DNS 传播或 CA processing）
export interface ProcessContext {
    client?: any;
    authorSave?: Record<string, Record<string, any>>;
    fromNewApply?: boolean;
    fromSetApply?: boolean;
    fromDnsAuthy?: boolean;
}

export async function processOne(env: Bindings, order_uuid: string) {
    let result: any[] = [];
    // 同一次请求内复用 ACME Client（共享 directoryCache、accountUrl、replay-nonce）
    // 与已拉取的授权信息，大幅减少 Cloudflare Workers 单次请求的 subrequest 次数。
    const ctx: ProcessContext = {};
    // 自愈检查：订单已创建（data 存在）但 list 中某些域名 auth 缺失，则回到 flag=1 重跑 setApply
    {
        let cur: any = (await saves.selectDB(
            env.DB_CF, "Apply", {uuid: {value: order_uuid}}))[0];
        if (cur && cur['data'] && cur['list']) {
            let cur_flag = Number(cur['flag']);
            if (cur_flag >= 1 && cur_flag < 4) {
                try {
                    let list_items: any[] = JSON.parse(cur['list']) || [];
                    let need_repair = list_items.length > 0 && list_items.some((it: any) => {
                        let auth_val = (it && (it['auth'] || it['text'])) || "";
                        return !auth_val && Number(it?.flag) < 4;
                    });
                    if (need_repair && cur_flag !== 1) {
                        await saves.updateDB(env.DB_CF, "Apply", {flag: 1}, {uuid: order_uuid});
                        console.log("processOne self-heal: reset flag=1 for order " + order_uuid);
                    }
                } catch (e) {
                    console.error("processOne self-heal parse error:", e);
                }
            }
        }
    }
    for (let i = 0; i < 8; i++) {
        let order_info: any = (await saves.selectDB(
            env.DB_CF, "Apply", {uuid: {value: order_uuid}}))[0];
        if (!order_info) break;
        let flag = Number(order_info['flag']);
        if (flag === 2 || flag === 5 || flag < 0) break;
        let order_user: any = (await saves.selectDB(
            env.DB_CF, "Users", {mail: {value: order_info['mail']}}))[0];
        if (!order_user) {
            await saves.updateDB(env.DB_CF, "Apply", {
                flag: -1,
                text: "处理失败: 找不到订单对应的用户记录",
            }, {uuid: order_uuid});
            result.push({texts: "处理失败: 找不到订单对应的用户记录"});
            break;
        }
        try {
            if (flag === 0) result.push(await newApply(env, order_user, order_info, ctx));
            else if (flag === 1) result.push(await setApply(env, order_user, order_info, ctx));
            else if (flag === 3) result.push(await dnsAuthy(env, order_user, order_info, ctx));
            else if (flag === 4) result.push(await getCerts(env, order_user, order_info, ctx));
            else break;
        } catch (e) {
            const msg = extractAcmeError(e);
            console.error("processOne error at flag=" + flag + ":", e);
            // 识别 Cloudflare Workers 单次调用 subrequest 次数限制：这是可恢复的临时上限，
            // 保留当前进度 flag（不打成 -1），交由后台 Cron（1 分钟内）或用户点击「立即处理」无缝接力完成。
            const isSubrequestLimit = /too many subrequests/i.test(msg);
            try {
                if (isSubrequestLimit && flag >= 1) {
                    await saves.updateDB(env.DB_CF, "Apply", {
                        text: "本轮处理已达单次请求上限，进度已保存，后台将在 1 分钟内自动接力完成（也可点击「立即处理」立即继续）",
                    }, {uuid: order_uuid});
                } else {
                    await saves.updateDB(env.DB_CF, "Apply",
                        {flag: -1, text: "处理失败: " + msg},
                        {uuid: order_uuid});
                }
            } catch (ue) {
                console.error("processOne persist error failed:", ue);
            }
            result.push({"texts": isSubrequestLimit ? "进度已保存，等待接力完成" : "处理失败: " + msg});
            break;
        }
        // 若本轮处理后 flag 未推进，防止死循环
        let next_info: any = (await saves.selectDB(
            env.DB_CF, "Apply", {uuid: {value: order_uuid}}))[0];
        if (!next_info || Number(next_info['flag']) === flag) break;
    }
    return result;
}

// 新增证书订单 =====================================================================================
export async function newApply(env: Bindings, order_user: any, order_info: any, ctx?: ProcessContext) {
    let client_data: any = ctx?.client ?? await getStart(env, order_user, order_info);
    if (client_data == null) {
        throw new Error("ACME 客户端初始化失败");
    }
    if (ctx) ctx.client = client_data;
    let domain_list: any = await getNames(order_info, true);
    try {
        let orders_data: any = JSON.stringify(await client_data.createOrder({identifiers: domain_list}));
        const timestamp = Date.now() + 7 * 24 * 60 * 60 * 1000;
        await saves.updateDB(env.DB_CF, "Apply", {
            flag: 1,
            next: timestamp,
            text: "订单创建成功，正在准备验证记录",
            data: orders_data,
        }, {uuid: order_info['uuid']});
        if (ctx) ctx.fromNewApply = true;
    } catch (e) {
        const msg = extractAcmeError(e);
        console.error("newApply createOrder failed:", e);
        try {
            await saves.updateDB(env.DB_CF, "Apply",
                {flag: -1, text: "订单创建失败: " + msg},
                {uuid: order_info['uuid']});
        } catch (ue) {
            console.error("newApply persist error failed:", ue);
        }
        const wrapped: any = new Error(msg);
        wrapped.cause = e;
        throw wrapped;
    }
    return {"texts": "订单创建成功"};
}

// 准备验证挑战 & Cloudflare DNS 自动写入（方案 B） ================================================
export async function setApply(env: Bindings, order_user: any, order_info: any, ctx?: ProcessContext) {
    const rawList: any[] = JSON.parse(order_info['list'] || "[]") || [];
    const orders_text: any = JSON.parse(order_info['data']);
    const client_data: any = ctx?.client ?? await getStart(env, order_user, order_info);
    if (ctx) ctx.client = client_data;
    // 刚由 newApply 创建的订单无需重复调 getOrder，直接复用
    const orders_data: any = (ctx?.fromNewApply && Array.isArray(orders_text?.authorizations))
        ? orders_text
        : await client_data.getOrder(orders_text);

    // 若订单在 CA 侧已经可以直接签发/已签发，直接跳到 flag=4
    if (orders_data?.status === "ready" || orders_data?.status === "valid" || orders_data?.status === "processing") {
        const doneList = rawList.map((it: any) => ({...it, flag: 4}));
        await saves.updateDB(env.DB_CF, "Apply", {
            list: JSON.stringify(doneList),
            flag: 4,
            data: JSON.stringify(orders_data),
            text: "域名授权已就绪，正在签发证书",
        }, {uuid: order_info['uuid']});
        return {"texts": "域名授权已就绪"};
    }

    const author_save: Record<string, Record<string, any>> = await getAuthy(client_data, orders_data, rawList);
    if (ctx) {
        ctx.authorSave = author_save;
        ctx.fromSetApply = true;
    }

    // 1) 仅清理本订单上一次遗留的 Cloudflare TXT 记录（精准按 cf_record_id 删，不误删同单其他记录）
    for (const domain_item of rawList) {
        if (domain_item['cf_zone_id'] && domain_item['cf_record_id']) {
            await agent.deleteTxtRecord(env, domain_item['cf_zone_id'], domain_item['cf_record_id']);
            domain_item['cf_record_id'] = "";
        }
    }

    // 2) 若包含 dns-auto 域名，提前读取 Cloudflare 配置并预热 Zone 列表缓存
    const hasDnsAuto = rawList.some((it: any) => it?.type === "dns-auto");
    let dcvToken = "";
    let dcvAgent = "";
    let dcvZones = "";
    let zoneListCache: Array<{ id: string; name: string; status: string }> | undefined = undefined;

    if (hasDnsAuto) {
        const [tok, ag, zn] = await Promise.all([
            readConf(env as any, "DCV_TOKEN"),
            readConf(env as any, "DCV_AGENT"),
            readConf(env as any, "DCV_ZONES"),
        ]);
        dcvToken = (tok ?? "").trim();
        dcvAgent = agent.normalizeDomain(ag ?? "");
        dcvZones = (zn ?? "").trim();

        if (dcvToken) {
            const zResp = await agent.cfRequest<any[]>(env, "GET", "/zones?per_page=50");
            if (zResp.success && Array.isArray(zResp.result)) {
                zoneListCache = zResp.result.map((z: any) => ({
                    id: String(z.id || ""),
                    name: String(z.name || ""),
                    status: String(z.status || ""),
                }));
            }
        }
    }

    const domain_save: any[] = [];
    const error_msgs: string[] = [];

    for (const domain_item of rawList) {
        const domain_name: string = String(domain_item.name || "");
        const authEntry = author_save[domain_name];

        if (!authEntry) {
            domain_item['auth'] = domain_item['auth'] || "";
            domain_item.flag = 1;
            error_msgs.push(`${domain_name}: 未获取到验证挑战，请稍后重试`);
            domain_save.push(domain_item);
            continue;
        }

        domain_item['auth'] = authEntry['text'];
        if (authEntry['data']?.type === 'http-01') {
            domain_item['token'] = authEntry['data']['token'];
        }

        // 若 CA 侧已缓存该域名的有效授权，跳过 DNS 写入直接进入签发
        if (authEntry['auth']?.status === 'valid' || authEntry['data']?.status === 'valid') {
            domain_item.flag = 4;
            domain_item.text = "域名已通过验证";
            domain_save.push(domain_item);
            continue;
        }

        if (domain_item['type'] !== "dns-auto") {
            domain_item.flag = 2;
            domain_save.push(domain_item);
            continue;
        }

        // ---------- dns-auto 自动验证模式 ----------
        if (!dcvToken) {
            domain_item.flag = 1;
            const err = "未配置 Cloudflare API Token (DCV_TOKEN)，请在「系统管理」或环境变量中配置";
            domain_item.text = err;
            error_msgs.push(`${domain_name}: ${err}`);
            domain_save.push(domain_item);
            continue;
        }

        // 优先方案 B：尝试在 Cloudflare 账号下自动匹配业务域名的 Zone，直接写入 _acme-challenge TXT 记录
        const {zone: directZone, error: directZoneErr} = await agent.resolveZoneForDomain(
            env,
            domain_name,
            {
                zoneListCache,
                // 若未配置 DCV_AGENT，则允许在 Token 缺少 Zone:Read 权限时回退使用 DCV_ZONES
                allowFallbackZoneId: !dcvAgent,
            }
        );

        if (directZone) {
            const cleanDomain = agent.normalizeDomain(domain_name);
            const recordName = `_acme-challenge.${cleanDomain}`;
            const createRes = await agent.createTxtRecord(
                env,
                directZone.zoneId,
                recordName,
                domain_item['auth'],
                `CertHub-ACME#${Date.now()}@${domain_name}`
            );

            if (createRes.success) {
                domain_item['mode'] = "cf-direct";
                domain_item['cf_zone_id'] = createRes.zoneId;
                domain_item['cf_record_id'] = createRes.recordId || "";
                domain_item['cf_record_name'] = createRes.recordName;
                domain_item['auto'] = createRes.recordName;
                domain_item['text'] = `已自动添加 Cloudflare TXT 记录 (${createRes.recordName})`;
                // 直接标记为 flag=3，交由下一步自动验证，无需人工介入
                domain_item.flag = 3;
            } else {
                domain_item.flag = 1;
                const err = `自动写入 Cloudflare TXT 记录失败: ${createRes.error || "未知错误"}`;
                domain_item.text = err;
                error_msgs.push(`${domain_name}: ${err}`);
            }
            domain_save.push(domain_item);
            continue;
        }

        // 兼容回退：如果业务域名不在当前 Cloudflare 账号下，但管理员配置了 DCV_AGENT，走 CNAME 委托模式
        if (dcvAgent) {
            const cleanDomain = agent.normalizeDomain(domain_name);
            const domain_auto_hash = await hmacSHA2(cleanDomain, order_user['mail']);
            const cnameTarget = `${domain_auto_hash.substring(0, 16)}.${dcvAgent}`;
            domain_item['auto'] = cnameTarget;
            domain_item['mode'] = "dcv-cname";

            let agentZoneId = dcvZones;
            if (!agentZoneId) {
                const {zone: agZone} = await agent.resolveZoneForDomain(env, dcvAgent, {zoneListCache});
                if (agZone) agentZoneId = agZone.zoneId;
            }

            if (!agentZoneId) {
                domain_item.flag = 1;
                const err = `未找到 DCV_AGENT (${dcvAgent}) 对应的 Cloudflare Zone ID，请配置 DCV_ZONES`;
                domain_item.text = err;
                error_msgs.push(`${domain_name}: ${err}`);
                domain_save.push(domain_item);
                continue;
            }

            const createRes = await agent.createTxtRecord(
                env,
                agentZoneId,
                cnameTarget,
                domain_item['auth'],
                `DCV-Agent#${Date.now()}@${domain_name}`
            );
            if (createRes.success) {
                domain_item['cf_zone_id'] = createRes.zoneId;
                domain_item['cf_record_id'] = createRes.recordId || "";
                domain_item['cf_record_name'] = createRes.recordName;
                // 若用户之前已配置好 CNAME 委托记录，直接进入 flag=3 自动验证（实现续期免手工）
                const cnameAlreadySet = await checkCnameDelegation(cleanDomain, cnameTarget);
                domain_item.flag = cnameAlreadySet ? 3 : 2;
                domain_item.text = cnameAlreadySet
                    ? `已更新 DCV 代理 TXT 并检测到 CNAME 生效`
                    : `已写入 DCV 代理 TXT，请添加 CNAME 指向 ${cnameTarget}`;
            } else {
                domain_item.flag = 1;
                const err = `无法设置 DCV 代理 TXT 记录: ${createRes.error || "未知错误"}`;
                domain_item.text = err;
                error_msgs.push(`${domain_name}: ${err}`);
            }
            domain_save.push(domain_item);
            continue;
        }

        // 既不在当前 Cloudflare 账号中，也没有配置 DCV_AGENT
        domain_item.flag = 1;
        const err = directZoneErr ||
            `未在 Cloudflare 账号中找到 ${domain_name} 对应的 Zone，请确认域名已托管在 Cloudflare 且 Token 具备 Zone:Read + DNS:Edit 权限`;
        domain_item.text = err;
        error_msgs.push(`${domain_name}: ${err}`);
        domain_save.push(domain_item);
    }

    // 汇总订单状态：
    // - 有任意条目 flag===1（写入失败/缺配置）→ 保持 1 并写出清晰报错
    // - 全部 >= 4 → 直接 4 签发
    // - 全部 >= 3 → 直接 3 自动验证（processOne 紧接着自动执行 dnsAuthy → getCerts！）
    // - 其余 → 2 等待用户手工配置 DNS/HTTP
    let order_flag = 2;
    let order_text = "";
    if (error_msgs.length > 0 || domain_save.some((it) => Number(it.flag) === 1)) {
        order_flag = 1;
        order_text = error_msgs.join("；") || "DNS 记录准备失败";
    } else if (domain_save.length > 0 && domain_save.every((it) => Number(it.flag) >= 4)) {
        order_flag = 4;
        order_text = "域名验证已通过，准备签发证书";
    } else if (domain_save.length > 0 && domain_save.every((it) => Number(it.flag) >= 3)) {
        order_flag = 3;
        order_text = "Cloudflare DNS 验证记录已自动写入，正在自动验证域名";
    } else {
        order_flag = 2;
        order_text = "验证记录已生成，请按提示完成 DNS/文件配置后点击验证";
    }

    await saves.updateDB(env.DB_CF, "Apply", {
        list: JSON.stringify(domain_save),
        flag: order_flag,
        text: order_text,
    }, {uuid: order_info['uuid']});

    return {"texts": order_text, "flag": order_flag};
}

// 修改验证状态 =====================================================================================
export async function opDomain(env: Bindings, order_user: any, order_info: any, sets_list: string[]) {
    let domain_list: any = order_info['list'];
    let domain_save: any[] = [];
    let domain_flag: number = 3;
    for (let domain_item of JSON.parse(domain_list || "[]")) {
        if (domain_item.flag >= 4) {
            domain_save.push(domain_item);
            continue;
        }
        if (sets_list.some(item => item.toLowerCase() === domain_item.name.toLowerCase()
            || item.toLowerCase() === "all")) {
            domain_item.flag = 3;
        } else {
            domain_flag = 2;
        }
        if (sets_list.length == 0 && domain_item.flag == 3) {
            await dnsAuthy(env, order_user, order_info);
            break;
        }
        domain_save.push(domain_item);
    }
    if (sets_list.length !== 0) {
        await saves.updateDB(env.DB_CF, "Apply", {
            list: JSON.stringify(domain_save),
            text: "订单域名验证状态修改成功",
            flag: domain_flag,
        }, {uuid: order_info['uuid']});
    }
    return {"texts": "处理成功"};
}

// 执行域名验证 ====================================================================================
export async function dnsAuthy(env: Bindings, order_user: any, order_info: any, ctx?: ProcessContext) {
    const rawList: any[] = JSON.parse(order_info['list'] || "[]") || [];
    const orders_text: any = JSON.parse(order_info['data']);
    const client_data: any = ctx?.client ?? await getStart(env, order_user, order_info);
    if (ctx) ctx.client = client_data;

    let author_save: Record<string, Record<string, any>>;
    let orders_data: any = orders_text;

    if (ctx?.fromSetApply && ctx?.authorSave) {
        // 紧接 setApply 执行：直接复用刚拉取的授权与挑战，省去重复 getOrder + getAuthorizations 请求
        author_save = ctx.authorSave;
    } else {
        orders_data = await client_data.getOrder(orders_text);
        if (orders_data?.status === "ready" || orders_data?.status === "valid" || orders_data?.status === "processing") {
            const doneList = rawList.map((it: any) => ({...it, flag: 4}));
            await saves.updateDB(env.DB_CF, "Apply", {
                data: JSON.stringify(orders_data),
                list: JSON.stringify(doneList),
                flag: 4,
                text: "域名验证通过，正在签发证书",
            }, {uuid: order_info['uuid']});
            if (ctx) ctx.fromDnsAuthy = true;
            return {"texts": "域名验证通过"};
        }
        author_save = await getAuthy(client_data, orders_data, rawList);
    }

    // 针对 cf-direct 刚写入的 TXT 记录：若紧接 setApply，先等待 2.5 秒让 CF 边缘完成同步，避免第 0 秒空查浪费 subrequests
    const hasAutoDirect = rawList.some((it: any) => it?.type === "dns-auto" && it?.mode === "cf-direct");
    if (hasAutoDirect && ctx?.fromSetApply) {
        await sleep(2500);
    }
    const maxAttempts = hasAutoDirect ? 5 : 2;
    const readyMap = new Map<string, boolean>();

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        let allReady = true;
        for (const domain_item of rawList) {
            const name = String(domain_item.name || "");
            if (readyMap.get(name) === true) continue;

            const author_data = author_save[name];
            if (!author_data) {
                readyMap.set(name, false);
                allReady = false;
                continue;
            }
            if (author_data.auth?.status === "valid" || author_data.data?.status === "valid") {
                readyMap.set(name, true);
                continue;
            }
            if (domain_item.type === "web-self") {
                // HTTP-01 本地原生 fetch 预检查：未部署验证文件时保留 flag=2 并提示，避免直接被 CA 打成失效
                const ok = await httpCheck(author_data, domain_item);
                readyMap.set(name, ok);
                if (!ok) allReady = false;
                continue;
            }
            const ok = await dnsCheck(author_save, domain_item);
            readyMap.set(name, ok);
            if (!ok) allReady = false;
        }
        if (allReady) break;
        if (attempt < maxAttempts) {
            console.log(`[dnsAuthy] DNS not propagated yet (attempt ${attempt}/${maxAttempts}), waiting 2s...`);
            await sleep(2000);
        }
    }

    const domain_save: any[] = [];
    let status_flag: number = 4;
    const domain_fail: string[] = [];
    const pending_auto: string[] = [];
    const pending_manual: string[] = [];

    for (const domain_item of rawList) {
        const name = String(domain_item.name || "");
        if (status_flag === -1) {
            domain_save.push(domain_item);
            continue;
        }

        const isReady = readyMap.get(name) === true;
        console.log("[dnsAuthy] check", name, "ready=", isReady, "mode=", domain_item.mode || domain_item.type);

        if (!isReady) {
            if (domain_item.type === "dns-auto" && domain_item.mode === "cf-direct") {
                // Cloudflare TXT 已自动写入，仅需等待 DNS 传播，保持 flag=3 供 Cron / 下次推进自动重试
                domain_item.flag = 3;
                domain_item.text = "Cloudflare TXT 记录已写入，等待全球 DNS 生效";
                pending_auto.push(name);
                if (status_flag > 3) status_flag = 3;
            } else if (domain_item.type === "web-self") {
                const tok = domain_item.token || author_save[name]?.data?.token || "";
                const clean = agent.normalizeDomain(name);
                domain_item.flag = 2;
                domain_item.text = `未在 http://${clean}/.well-known/acme-challenge/${tok} 检测到匹配的验证文件内容`;
                pending_manual.push(name);
                if (status_flag > 2) status_flag = 2;
            } else {
                domain_item.flag = 2;
                domain_item.text = "未检测到有效的 DNS 验证记录，请确认已生效";
                pending_manual.push(name);
                if (status_flag > 2) status_flag = 2;
            }
            domain_save.push(domain_item);
            continue;
        }

        const author_data: Record<string, any> = author_save[name];
        const chStatus = author_data?.data?.status;
        const azStatus = author_data?.auth?.status;

        if (azStatus === "valid" || chStatus === "valid") {
            domain_item.flag = 4;
            domain_item.text = "验证通过";
            domain_save.push(domain_item);
            continue;
        }

        if (azStatus === "invalid" || chStatus === "invalid") {
            const errDetail = author_data?.data?.error?.detail || "CA 验证状态已失效";
            domain_item.flag = -1;
            domain_item.text = errDetail;
            domain_fail.push(`${name}: ${errDetail}`);
            status_flag = -1;
            domain_save.push(domain_item);
            continue;
        }

        if (chStatus === "pending" || chStatus === "processing") {
            try {
                // 注意：此处不再调用 acme-client 的 client_data.verifyChallenge()，
                // 避免在 Cloudflare Workers 环境下触发未打补丁的 axios (HTTP-01) 或本地 DNS 缓存误报。
                // 上方 DoH dnsCheck 已确认记录生效，直接通知 ACME CA 验证并等待结果。
                if (chStatus === "pending") {
                    const submit_flag = await client_data.completeChallenge(author_data.data);
                    console.log("[dnsAuthy] completeChallenge:", name, submit_flag?.status);
                }
                const result_flag = await client_data.waitForValidStatus(author_data.data);
                console.log("[dnsAuthy] waitForValidStatus:", name, result_flag?.status);
                if (result_flag?.status === "valid") {
                    domain_item.flag = 4;
                    domain_item.text = "验证通过";
                } else {
                    const errDetail = result_flag?.error?.detail || `验证未通过 (status=${result_flag?.status})`;
                    domain_item.flag = -1;
                    domain_item.text = errDetail;
                    domain_fail.push(`${name}: ${errDetail}`);
                    status_flag = -1;
                }
            } catch (error) {
                const errMsg = extractAcmeError(error);
                console.error("[dnsAuthy] remote verify error:", name, error);
                domain_item.flag = -1;
                domain_item.text = errMsg;
                domain_fail.push(`${name}: ${errMsg}`);
                status_flag = -1;
            }
        }
        domain_save.push(domain_item);
    }

    orders_data = await client_data.getOrder(orders_text);

    let status_text = "域名验证通过，正在签发证书";
    if (status_flag === -1) {
        status_text = "域名验证失败: " + (domain_fail.join("；") || "未知原因");
    } else if (status_flag === 3) {
        status_text = `Cloudflare TXT 记录已写入 (${pending_auto.join(", ")})，正等待 DNS 传播生效，后台将在 1 分钟内自动重试（也可稍后点击「立即处理」）`;
    } else if (status_flag === 2) {
        const hasHttpManual = domain_save.some((it) => it.flag === 2 && it.type === "web-self");
        status_text = hasHttpManual
            ? `未检测到有效的验证文件/DNS 记录 (${pending_manual.join(", ")})，请按提示完成部署后重试`
            : `未检测到有效的 DNS 验证记录 (${pending_manual.join(", ")})，请确认解析记录已添加并生效后重试`;
    }

    await saves.updateDB(env.DB_CF, "Apply", {
        data: JSON.stringify(orders_data),
        list: JSON.stringify(domain_save),
        flag: status_flag,
        text: status_text,
    }, {uuid: order_info['uuid']});

    // 若已彻底失败，清理临时 TXT 记录
    if (status_flag === -1) {
        await cleanupOrderDnsRecords(env, {uuid: order_info['uuid'], list: JSON.stringify(domain_save)});
    }

    if (status_flag === 4 && ctx) {
        ctx.fromDnsAuthy = true;
    }

    return {"texts": status_text, "flag": status_flag};
}

// 完成证书申请 #######################################################################################################
export async function getCerts(env: Bindings, order_user: any, order_info: any, ctx?: ProcessContext) {
    const orders_text: any = JSON.parse(order_info['data']);
    const client_data: any = ctx?.client ?? await getStart(env, order_user, order_info);
    if (ctx) ctx.client = client_data;
    // 若紧接 dnsAuthy 且 orders_text 已经是 ready/valid，直接复用，省掉 1 次 getOrder
    let orders_data: any = (ctx?.fromDnsAuthy && (orders_text?.status === "ready" || orders_text?.status === "valid"))
        ? orders_text
        : await client_data.getOrder(orders_text);

    console.log('[getCerts] order status:', orders_data?.status);

    if (orders_data.status === "invalid") {
        const errDetail = orders_data?.error?.detail || "证书签发失败（CA 订单状态 invalid）";
        await saves.updateDB(env.DB_CF, "Apply", {
            flag: -1,
            data: JSON.stringify(orders_data),
            text: errDetail,
        }, {uuid: order_info['uuid']});
        await cleanupOrderDnsRecords(env, order_info);
        return {"texts": errDetail};
    }

    if (orders_data.status === 'ready') {
        const domainsListCSR: string[] = await getNames(order_info, false);
        // 复用已有私钥或重新生成（默认兜底 eccp256，防止 privateKeyText 为空）
        let privateKeyInput: any = order_info['keys'] && String(order_info['keys']).includes("PRIVATE KEY")
            ? order_info['keys']
            : null;

        if (!privateKeyInput) {
            if (order_info['type'] === "rsa2048") {
                privateKeyInput = await acme.crypto.createPrivateRsaKey(2048);
            } else if (order_info['type'] === "eccp384") {
                privateKeyInput = await acme.crypto.createPrivateEcdsaKey('P-384');
            } else {
                privateKeyInput = await acme.crypto.createPrivateEcdsaKey('P-256');
            }
        }

        // 从 order_info.main 正确读取可选主体信息（仅传入非空项）
        let subjectObj: Record<string, any> = {};
        try {
            subjectObj = JSON.parse(order_info['main'] || "{}") || {};
        } catch { /* ignore */ }

        const csrOpts: Record<string, any> = {
            altNames: domainsListCSR,
            commonName: domainsListCSR[0],
        };
        if (subjectObj.C) csrOpts.country = subjectObj.C;
        if (subjectObj.S) csrOpts.state = subjectObj.S;
        if (subjectObj.ST) csrOpts.locality = subjectObj.ST;
        if (subjectObj.O) csrOpts.organization = subjectObj.O;
        if (subjectObj.OU) csrOpts.organizationUnit = subjectObj.OU;

        const [privateKeyBuff, certificateCSR] = await acme.crypto.createCsr(csrOpts, privateKeyInput);
        await saves.updateDB(env.DB_CF, "Apply", {
            keys: privateKeyBuff.toString(),
        }, {uuid: order_info['uuid']});

        orders_data = await client_data.finalizeOrder(orders_data, certificateCSR);
        console.log('[getCerts] finalizeOrder status:', orders_data?.status);
        await saves.updateDB(env.DB_CF, "Apply", {
            data: JSON.stringify(orders_data),
            text: "证书签发请求提交成功，等待 CA 出证",
        }, {uuid: order_info['uuid']});
    }

    // 若处于 processing，短轮询等待 CA 出证（每次间隔 3 秒、最多 4 次，配合 nonce 复用仅消耗 1~4 个 subrequests）
    if (orders_data.status === 'processing' || orders_data.status === 'ready') {
        for (let i = 0; i < 4; i++) {
            await sleep(3000);
            orders_data = await client_data.getOrder(orders_data);
            console.log(`[getCerts] poll ${i + 1}/4 status:`, orders_data?.status);
            if (orders_data.status === 'valid' || orders_data.status === 'invalid') break;
        }
        await saves.updateDB(env.DB_CF, "Apply", {
            data: JSON.stringify(orders_data),
        }, {uuid: order_info['uuid']});
    }

    if (orders_data.status === 'invalid') {
        const errDetail = orders_data?.error?.detail || "证书签发失败（CA 拒绝签发）";
        await saves.updateDB(env.DB_CF, "Apply", {
            flag: -1,
            text: errDetail,
        }, {uuid: order_info['uuid']});
        await cleanupOrderDnsRecords(env, order_info);
        return {"texts": errDetail};
    }

    if (orders_data.status === 'processing') {
        console.log('[getCerts] still processing, will retry on next cron/click');
        await saves.updateDB(env.DB_CF, "Apply", {
            text: "证书正在等待 CA 完成签发，后台将在 1 分钟内自动获取",
        }, {uuid: order_info['uuid']});
        return {"texts": "证书正在等待完成签发"};
    }

    if (orders_data.status === 'valid') {
        const certificate: string = await client_data.getCertificate(orders_data);
        // 默认 +90 天；尝试从证书中读取真实过期时间
        let expireTs = Date.now() + 90 * 24 * 60 * 60 * 1000;
        try {
            const certInfo: any = acme.crypto.readCertificateInfo(certificate);
            if (certInfo?.notAfter) {
                const parsed = new Date(certInfo.notAfter).getTime();
                if (Number.isFinite(parsed) && parsed > Date.now()) {
                    expireTs = parsed;
                }
            }
        } catch { /* ignore, fallback 90d */ }

        await saves.updateDB(env.DB_CF, "Apply", {
            cert: certificate,
            flag: 5,
            next: expireTs,
            data: JSON.stringify(orders_data),
            text: "恭喜！证书已成功签发",
        }, {uuid: order_info['uuid']});

        // 签发完成后自动清理临时 Cloudflare TXT 记录
        await cleanupOrderDnsRecords(env, order_info);
        return {"texts": "恭喜！证书已成功签发"};
    }

    return {"texts": `当前订单状态: ${orders_data?.status || "unknown"}`};
}

// 吊销证书 ########################################################################################
export const REVOKE_REASONS = new Set<number>([0, 1, 2, 3, 4, 5, 6, 8, 9, 10]);

export async function revokeCert(env: Bindings, order_info: any, reason: number = 0) {
    const cert_pem: string = order_info?.cert || "";
    if (!cert_pem || !/BEGIN CERTIFICATE/.test(cert_pem)) {
        return {"flags": 5, "texts": "当前订单未签发证书，无需吊销"};
    }
    let order_user: any = (await saves.selectDB(
        env.DB_CF, "Users", {mail: {value: order_info['mail']}}))[0];
    if (!order_user) return {"flags": 5, "texts": "找不到订单对应的用户信息"};

    let client_data: any;
    try {
        client_data = await getStart(env, order_user, order_info);
    } catch (e) {
        const msg = extractAcmeError(e);
        return {"flags": 5, "texts": "ACME 账户初始化失败: " + msg};
    }
    if (client_data == null) return {"flags": 5, "texts": "ACME 账户初始化失败"};

    let reason_code = Number(reason);
    if (!Number.isFinite(reason_code) || !REVOKE_REASONS.has(reason_code)) reason_code = 0;

    try {
        await client_data.revokeCertificate(cert_pem, {reason: reason_code});
    } catch (e: any) {
        const msg = extractAcmeError(e);
        console.error("revokeCert acme error:", e);
        try {
            await saves.updateDB(env.DB_CF, "Apply",
                {text: "证书吊销失败: " + msg},
                {uuid: order_info['uuid']});
        } catch { /* ignore */ }
        return {"flags": 5, "texts": "证书吊销失败: " + msg};
    }

    const timestamp = Date.now();
    await saves.updateDB(env.DB_CF, "Apply",
        {flag: -1, text: "证书已吊销 (reason=" + reason_code + ")", next: timestamp},
        {uuid: order_info['uuid']});
    return {"flags": 0, "texts": "证书吊销成功"};
}

// 获取域名信息 ####################################################################################
async function getNames(order_info: any, full: boolean = false) {
    let domain_save: any[] = [];
    let domain_data = JSON.parse(order_info['list']);
    for (const uid in domain_data) {
        const domain_now = domain_data[uid];
        const isIP = !!domain_now['isIP'];
        if (full) {
            // ACME RFC 8555 identifier type 仅支持 'dns' 或 'ip'（修复 web-self 被错拼成 'web' 的 bug）
            domain_save.push({
                type: isIP ? 'ip' : 'dns',
                value: domain_now['name'],
            });
        } else {
            domain_save.push(domain_now['name']);
        }
    }
    return domain_save;
}

// 获取操作接口 ####################################################################################
async function getStart(env: Bindings, order_user: any, order_info: any) {
    const sign = String(order_info['sign'] || "lets-encrypt");
    let acme_url = acme_url_map[sign];
    if (!acme_url) {
        throw new Error(`不支持的证书厂商: ${sign}`);
    }

    // 支持自定义 Let's Encrypt 目录 / 反代 URL（解决部分 Workers 节点直连 LE 报 525 的问题）
    if (sign === "lets-encrypt") {
        const customLeDir = ((await readConf(env as any, "LE_DIRECTORY")) ?? "").trim();
        if (customLeDir) acme_url = customLeDir;
    }

    // 从 Confs / env 读取三家 EAB CA 的账户凭据
    const [GTS_KeyTS, GTS_keyID, GTS_keyMC,
        SSL_KeyTS, SSL_keyID, SSL_keyMC,
        ZRO_KeyTS, ZRO_keyID, ZRO_keyMC] = await Promise.all([
        readConf(env as any, "GTS_KeyTS"),
        readConf(env as any, "GTS_keyID"),
        readConf(env as any, "GTS_keyMC"),
        readConf(env as any, "SSL_KeyTS"),
        readConf(env as any, "SSL_keyID"),
        readConf(env as any, "SSL_keyMC"),
        readConf(env as any, "ZRO_KeyTS"),
        readConf(env as any, "ZRO_keyID"),
        readConf(env as any, "ZRO_keyMC"),
    ]);

    // 确保普通用户自身具备 ACME 账户私钥（老用户或缺失时自动补全）
    let userKey = String(order_user?.['keys'] || "").trim();
    if ((sign === "lets-encrypt" || sign === "bypass-trust") && !userKey) {
        const {privateKey} = generateKeyPairSync("ec", {namedCurve: "prime256v1"});
        userKey = privateKey.export({type: "pkcs8", format: "pem"}) as string;
        order_user['keys'] = userKey;
        if (order_user?.['mail']) {
            await saves.updateDB(env.DB_CF, "Users", {keys: userKey}, {mail: order_user['mail']});
        }
    }

    const acme_key_map: Record<string, string> = {
        "lets-encrypt": userKey,
        "google-trust": (GTS_KeyTS ?? "").trim(),
        "bypass-trust": userKey,
        "zeroca-trust": (ZRO_KeyTS ?? "").trim(),
        "sslcom-trust": (SSL_KeyTS ?? "").trim(),
    };
    const acme_eab_map: Record<string, any> = {
        "lets-encrypt": undefined,
        "google-trust": {kid: (GTS_keyID ?? "").trim(), hmacKey: (GTS_keyMC ?? "").trim()},
        "bypass-trust": undefined,
        "zeroca-trust": {kid: (ZRO_keyID ?? "").trim(), hmacKey: (ZRO_keyMC ?? "").trim()},
        "sslcom-trust": {kid: (SSL_keyID ?? "").trim(), hmacKey: (SSL_keyMC ?? "").trim()},
    };

    // 校验 EAB 厂商凭据是否已配置，避免传空串给 acme-client 抛出晦涩的底层加密报错
    const accountKey = acme_key_map[sign];
    const eab = acme_eab_map[sign];
    if (eab !== undefined && (!accountKey || !eab.kid || !eab.hmacKey)) {
        const caLabel = CA_LABEL_MAP[sign] || sign;
        throw new Error(
            `未配置 ${caLabel} 的 ACME 账户凭据（账户私钥与 EAB KID/HMAC），请前往「系统管理 → 证书提供商」配置，或改选免配置的 Let's Encrypt`
        );
    }
    if (!accountKey) {
        throw new Error("缺少 ACME 账户私钥，请在「个人面板」重新生成 ACME 密钥");
    }

    if (sign === "sslcom-trust") {
        acme_url += String(order_info['type'] || "eccp256").substring(0, 3);
    }

    const client_data: Client = new acme.Client({
        directoryUrl: acme_url,
        accountKey: accountKey,
        externalAccountBinding: eab,
    });

    try {
        client_data.getAccountUrl();
    } catch {
        try {
            await client_data.createAccount({
                termsOfServiceAgreed: true,
                contact: ['mailto:' + order_user['mail']],
            });
        } catch (e) {
            if (e instanceof Error) {
                console.error("createAccount error:", e.message, e.stack);
            } else {
                console.error("createAccount unknown error:", e);
            }
            throw e;
        }
    }
    return client_data;
}

// 获取验证数据 ####################################################################################
async function getAuthy(client_data: any, orders_data: any, domain_items?: any[]) {
    const preferHttpSet = new Set<string>();
    if (Array.isArray(domain_items)) {
        for (const it of domain_items) {
            if (it?.type === "web-self" || it?.isIP) {
                preferHttpSet.add(String(it.name || "").toLowerCase());
            }
        }
    }

    const author_list: any[] = await client_data.getAuthorizations(orders_data);
    const author_maps: Record<string, any> = {};

    for (const author_data of author_list) {
        const author_info: any = author_data['identifier'];
        let author_name: string = author_info['value'];
        if (author_data['wildcard'] === true) {
            author_name = "*." + author_name;
        }

        const preferHttp = preferHttpSet.has(author_name.toLowerCase());
        const preferredOrder = preferHttp ? ["http-01", "dns-01"] : ["dns-01", "http-01"];

        let author_save: any = undefined;
        for (const chType of preferredOrder) {
            const found = (author_data['challenges'] || []).find((c: any) => c.type === chType);
            if (found) {
                author_save = found;
                break;
            }
        }
        if (author_save == undefined) continue;

        const author_text = await client_data.getChallengeKeyAuthorization(author_save);
        author_maps[author_name] = {
            text: author_text,
            data: author_save,
            auth: author_data,
        };
    }
    return author_maps;
}

async function checkCnameDelegation(cleanDomain: string, expectedTarget: string): Promise<boolean> {
    const expected = agent.normalizeDomain(expectedTarget);
    if (!expected) return false;
    const records = await query.queryDNS(`_acme-challenge.${cleanDomain}`, "CNAME");
    return records.some((r) => agent.normalizeDomain(r.data) === expected);
}

async function httpCheck(author_data: any, domain_item: any): Promise<boolean> {
    const token = String(domain_item?.token || author_data?.data?.token || "").trim();
    const expectedAuth = String(domain_item?.auth || author_data?.text || "").trim();
    const cleanDomain = agent.normalizeDomain(domain_item?.name || "");
    if (!token || !expectedAuth || !cleanDomain) return false;
    const url = `http://${cleanDomain}/.well-known/acme-challenge/${token}`;
    try {
        const res = await fetch(url, {redirect: "follow"});
        if (!res.ok) return false;
        const body = (await res.text()).trim();
        return body === expectedAuth;
    } catch (e) {
        console.warn("[httpCheck] fetch failed:", url, e);
        return false;
    }
}

async function dnsCheck(author_save: any, domain_item: any): Promise<boolean> {
    if (author_save[domain_item.name] == undefined) return false;
    const cleanDomain = agent.normalizeDomain(domain_item.name);
    const expectedAuth = String(domain_item.auth || "").trim();

    // 1) 方案 B（Cloudflare 直连 TXT）或 手动 TXT（dns-self）
    if (domain_item.type !== "dns-auto" || domain_item.mode === "cf-direct") {
        const recordName = `_acme-challenge.${cleanDomain}`;
        // cf-direct 记录写在 Cloudflare DNS 上，直接查询 Cloudflare DoH（1 次请求即拿到最新值，节省 subrequests）
        const records = domain_item.mode === "cf-direct"
            ? await query.queryDNS(recordName, "TXT", "https://cloudflare-dns.com/dns-query")
            : await query.queryDNS(recordName, "TXT");
        return records.some((r) => String(r.data || "").trim() === expectedAuth);
    }

    // 2) 兼容 DCV CNAME 代理模式：检查 CNAME 是否指向 domain_item.auto，且代理域 TXT 已生效
    const expectedCname = agent.normalizeDomain(domain_item.auto || "");
    if (!expectedCname) return false;
    const cnameOk = await checkCnameDelegation(cleanDomain, expectedCname);
    if (!cnameOk) return false;
    const txtRecords = await query.queryDNS(expectedCname, "TXT");
    if (txtRecords.length === 0) return false;
    return txtRecords.some((r) => String(r.data || "").trim() === expectedAuth);
}
