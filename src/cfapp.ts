import {serveStatic} from 'hono/cloudflare-workers' // @ts-ignore
import manifest from '__STATIC_CONTENT_MANIFEST'
import * as index from './index'
import * as certs from './certs'
import {cleanDNS} from './query'

// SPA fallback: 尝试访问请求路径对应的静态文件，失败后回退到 index.html
index.app.use("*", serveStatic({manifest: manifest, root: "./"}));
index.app.get("*", serveStatic({
    manifest: manifest,
    root: "./",
    path: "index.html",
} as any));
// export default index.app
index.app.fire()

// 定时任务 ############################################################################################################
export default {
    async fetch(request: Request, env: index.Bindings, ctx: ExecutionContext) {
        return index.app.fetch(request, env, ctx);
    },
    async scheduled(controller: ScheduledController, env: index.Bindings, ctx: ExecutionContext) {
        console.log('[cron] Cron job triggered:', controller?.cron);
        const run = async () => {
            try {
                const res = await certs.Processing(env);
                console.log('[cron] Processing finished, handled:', res.length);
            } catch (error) {
                console.error('[cron] Error processing certificates:', error);
            }

            // 每天 UTC 03:00 自动清理超过 7 天的遗留临时 DNS 记录
            const now = new Date();
            if (now.getUTCHours() === 3 && now.getUTCMinutes() === 0) {
                try {
                    const cleanRes = await cleanDNS(env);
                    console.log('[cron] cleanDNS finished:', cleanRes);
                } catch (error) {
                    console.error('[cron] Error cleaning DNS:', error);
                }
            }
        };
        ctx.waitUntil(run());
    },
};
