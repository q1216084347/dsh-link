// DSH Web 设置页 ↔ 网关的本地 RPC 通道（仅 loopback 可信）。

import { LINK_RPC_CHANNEL } from './service.js';
import { hostName } from './core.js';

const SEG = /^[A-Za-z0-9_$.-]+$/;

function endpointFromPath(pathname) {
  if (!pathname.startsWith(`${LINK_RPC_CHANNEL}/`)) return null;
  const endpoint = pathname.slice(LINK_RPC_CHANNEL.length + 1);
  if (endpoint.split('/').some((s) => !s || s === '.' || s === '..' || !SEG.test(s))) return null;
  return endpoint;
}

function response(rpcId, result) {
  return JSON.stringify({ type: 'server-response', rpcId, result });
}

function bad(rpcId, message) {
  return response(rpcId, { ok: false, error: { code: 'bad-request', message, details: { issues: [{ message }] } } });
}

function trustedLoopback(req) {
  const host = String(req.headers?.host ?? '');
  const name = hostName(host);
  if (!['127.0.0.1', 'localhost', '::1'].includes(name)) return false;
  if (req.headers['sec-fetch-site'] === 'cross-site') return false;
  const origin = req.headers.origin;
  if (!origin) return true;
  try { return new URL(origin).host === host; } catch { return false; }
}

function requestKind(request) {
  const kind = String(request?.headers?.get?.('x-dsh-link-client-kind') || '').toLowerCase();
  return ['lan', 'public', 'loopback'].includes(kind) ? kind : 'loopback';
}

export function installLinkRpc(ctx, service, log = () => {}) {
  const handler = async (endpoint, payload = {}, signal, request = null) => {
    if (signal?.aborted) {
      return { ok: false, error: { code: 'cancelled', message: 'cancelled', details: {} } };
    }
    // 插件跑在 DSH Web 进程里，网关代理过来的请求 Host 已被改写成 loopback；
    // 必须用网关写入的来源头判断可见性，否则网络端能读到本机机密。
    const kind = requestKind(request);
    return service.rpcHandler(endpoint, payload, {
      kind,
      sensitive: kind === 'loopback' || kind === 'public' || service.settings.lanAuthEnabled,
      lanLocal: kind === 'loopback',
    });
  };

  const fetchHandler = {
    async fetch(request) {
      const endpoint = endpointFromPath(new URL(request.url).pathname);
      if (request.method !== 'POST' || !endpoint) return new Response('not found', { status: 404 });
      const type = String(request.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
      if (type !== 'application/json') return new Response('json required', { status: 415 });
      let body;
      try { body = await request.json(); } catch { return new Response('bad json', { status: 400 }); }
      const rpcId = typeof body?.rpcId === 'string' ? body.rpcId : 'invalid-request';
      const method = typeof body?.method === 'string' ? body.method : null;
      if (rpcId === 'invalid-request' || !method) {
        return new Response(bad('invalid-request', 'invalid request'), {
          status: 200, headers: { 'content-type': 'application/json' },
        });
      }
      if (method !== endpoint) {
        return new Response(bad(rpcId, `method ${method} != endpoint ${endpoint}`), {
          status: 200, headers: { 'content-type': 'application/json' },
        });
      }
      try {
        const result = await handler(endpoint, body.payload, request.signal, request);
        return new Response(response(rpcId, result), {
          status: 200, headers: { 'content-type': 'application/json' },
        });
      } catch (err) {
        log(`dsh-link: rpc failure ${err?.message || err}`);
        return new Response(`handler failure: ${err}`, { status: 500 });
      }
    },
  };

  const webServer = ctx?.webServer;
  if (webServer && typeof webServer.register === 'function') {
    const connection = ctx?.connection;
    const route = {
      kind: 'prefix',
      path: LINK_RPC_CHANNEL,
      handler: async (req, res) => {
        let rejection;
        if (typeof connection?.requestRejection === 'function') {
          try { rejection = connection.requestRejection(req); } catch { rejection = 403; }
        } else if (!trustedLoopback(req)) {
          rejection = 403;
        }
        if (rejection !== undefined) {
          res.writeHead(rejection, { 'content-type': 'text/plain; charset=utf-8' });
          res.end(rejection === 401 ? 'unauthorized' : 'forbidden');
          return;
        }
        const chunks = [];
        let size = 0;
        for await (const chunk of req) {
          size += chunk.length;
          if (size > 8 * 1024 * 1024) {
            res.writeHead(413); res.end(); req.destroy(); return;
          }
          chunks.push(chunk);
        }
        const url = `http://${req.headers.host || '127.0.0.1'}${req.url}`;
        const request = new Request(url, {
          method: req.method || 'GET',
          headers: Object.fromEntries(Object.entries(req.headers).filter(([, v]) => typeof v === 'string')),
          body: chunks.length ? Buffer.concat(chunks) : undefined,
        });
        const out = await fetchHandler.fetch(request);
        res.writeHead(out.status, Object.fromEntries(out.headers.entries()));
        res.end(await out.text());
      },
    };
    const registered = webServer.register(route);
    return () => {
      if (typeof registered === 'function') registered();
    };
  }

  if (ctx?.connection?.rpc?.handle) {
    return ctx.connection.rpc.handle(LINK_RPC_CHANNEL, handler, { authority: 'loopback' });
  }
  log('dsh-link: no RPC transport available');
  return () => {};
}
