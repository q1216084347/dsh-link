// DSH 插件入口：随 dsh web 启动网关，注册设置页 RPC。

import { createDshLinkService } from './service.js';
import { installLinkRpc } from './rpc.js';
import { randomSessionKey } from './core.js';

export const name = 'dsh-link';
export const inject = ['connection', 'webServer'];

export function apply(ctx, config = {}) {
  const logger = ctx.logger?.(name) ?? console;
  const dshPort = config.dshPort ?? ctx.webServer?.port;
  if (!dshPort) {
    logger.error?.('dsh-link: cannot get dsh web port, gateway not started');
    return () => {};
  }

  const launchToken = () => {
    try {
      const fn = ctx.connection?.authenticatedUrl;
      if (typeof fn !== 'function') return '';
      const url = new URL(fn.call(ctx.connection, `http://127.0.0.1:${dshPort}`));
      return url.searchParams.get('token') || '';
    } catch { return ''; }
  };

  const service = createDshLinkService({
    home: config.home || process.env.DSH_HOME || undefined,
    dshPort,
    port: config.port,
    launchToken,
    log: (...args) => logger.info?.(...args) ?? logger.log?.(...args),
    sessionKey: randomSessionKey(),
  });

  const disposeRpc = installLinkRpc(ctx, service, (msg) => logger.error?.(msg));

  void service.start().catch((err) => {
    logger.error?.(`dsh-link: gateway start failed: ${err?.message || err}`);
  });

  ctx.effect(() => async () => {
    try { disposeRpc(); } catch { /* ignore */ }
    await service.dispose();
  }, 'dsh-link: stop gateway and tunnel');
}

export { createDshLinkService };
