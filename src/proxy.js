// HTTP / WebSocket 反向代理：把手机请求改写成 loopback 权威后转给本机 dsh web。
// DSH 的浏览器信任栅栏只认 loopback，所以 Host / Origin / Referer 都改写为
// 127.0.0.1:<dshPort>，WS 升级也原样透传，保证流式输出和双向操作实时同步。

import { createServer } from 'node:http';
import { request as httpRequest } from 'node:http';
import { randomBytes } from 'node:crypto';
import { readFile, stat } from 'node:fs/promises';
import { join, extname, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkAccess, checkPin, classifyHost, clientIp, createRateLimiter, disabledPageHtml, loginPageHtml, policyHost, sessionCookie, upstreamErrorHtml } from './core.js';
import { MOBILE_INJECTION } from './mobile-inject.js';

const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.ico': 'image/x-icon',
};

// 局域网关闭后仍必须保留的「管理入口」：手机靠这些接口重新开启局域网/公网。
// health/upstream 不在此列——它们要准确反映「局域网不可访问」。
const LAN_MANAGEMENT_PATHS = new Set([
  '/dsh-link/admin', '/dsh-link/status', '/dsh-link/rpc', '/dsh-link-login', '/dsh-link/verify',
]);

// 这些接口自身会鉴权，但此前绕过了 proxy 的限速。?token= 也走这里，
// 必须同步做失败计数，否则管理接口会成为无限速的 PIN 爆破入口。
const PROTECTED_MANAGEMENT_PATHS = new Set([
  '/dsh-link/admin', '/dsh-link/status', '/dsh-link/rpc', '/dsh-link/verify',
]);

function stripDesktopMarkers(pathWithQuery) {
  try {
    const u = new URL(pathWithQuery, 'http://dsh.invalid');
    let changed = false;
    for (const k of [...u.searchParams.keys()]) {
      if (k.startsWith('dsh-desktop-')) { u.searchParams.delete(k); changed = true; }
    }
    return changed ? `${u.pathname}${u.search}` : pathWithQuery;
  } catch { return pathWithQuery; }
}

// 网关 PIN 只用于本机认证，绝不能 forwarded 到 DSH 上游或日志。
function stripAuthToken(pathWithQuery) {
  try {
    const u = new URL(pathWithQuery, 'http://dsh.invalid');
    if (!u.searchParams.has('token')) return pathWithQuery;
    u.searchParams.delete('token');
    return `${u.pathname}${u.search}`;
  } catch { return pathWithQuery; }
}

function hasQueryToken(pathWithQuery) {
  try { return new URL(pathWithQuery, 'http://x').searchParams.has('token'); } catch { return false; }
}

function cspWithNonce(value, nonce) {
  const source = `'nonce-${nonce}'`;
  let next = String(value ?? '');
  const add = (directive) => {
    if (!new RegExp(`${directive}([\\s;]|$)`, 'i').test(next)) {
      return `${next}${next ? '; ' : ''}${directive} 'self' ${source}`;
    }
    return next.replace(new RegExp(`(^|;\\s*)${directive}(?=[\\s;]|$)([^;]*)`, 'i'), (match, prefix, sources) => {
      if (sources.includes(source)) return match;
      const cleaned = sources.replace(/'none'/gi, '');
      return `${prefix}${directive}${cleaned} ${source}`;
    });
  };
  next = add('script-src-elem');
  next = add('script-src');
  return next;
}

function hasDshAuthCookie(cookieHeader) {
  return /dsh-auth-/.test(String(cookieHeader ?? ''));
}

function withLaunchToken(pathWithQuery, method, cookieHeader, launchToken) {
  if (method !== 'GET' || !launchToken) return pathWithQuery;
  try {
    const u = new URL(pathWithQuery, 'http://dsh.invalid');
    if (u.pathname !== '/' || hasDshAuthCookie(cookieHeader)) return pathWithQuery;
    u.searchParams.set('token', launchToken);
    return `${u.pathname}${u.search}`;
  } catch { return pathWithQuery; }
}

function injectIntoHtml(body, injection) {
  if (!injection) return body;
  const text = body.toString('utf8');
  const at = text.search(/<head[^>]*>/i);
  if (at >= 0) {
    const end = text.indexOf('>', at) + 1;
    return Buffer.from(text.slice(0, end) + injection + text.slice(end));
  }
  return Buffer.from(injection + text);
}

function writeUnauthorized(res, { isPublic, error = '', retryAfter = 0, next = '/' }) {
  res.writeHead(error === 'locked' ? 429 : 401, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    ...(retryAfter ? { 'retry-after': String(retryAfter) } : {}),
  });
  res.end(loginPageHtml({ isPublic, error, retryAfter, next }));
}

const WS_PING = Buffer.from([0x89, 0x00]);

function attachHeartbeat(socket, { intervalMs = 30_000, missLimit = 8 } = {}) {
  let misses = 0;
  let stopped = false;
  const onData = () => { misses = 0; };
  const timer = setInterval(() => {
    if (stopped) return;
    if (!socket.destroyed) { try { socket.write(WS_PING); } catch { /* ignore */ } }
    if (missLimit <= 0) return;
    if (++misses >= missLimit) socket.destroy();
  }, intervalMs);
  timer.unref?.();
  socket.on('data', onData);
  const cleanup = () => {
    if (stopped) return;
    stopped = true;
    clearInterval(timer);
    socket.off('data', onData);
  };
  socket.on('close', cleanup);
  socket.on('error', cleanup);
}

/**
 * 创建网关代理。
 * @param {object} opts
 * @param {number} opts.port 网关监听端口
 * @param {{host:string,port:number}|() => {host:string,port:number}} opts.upstream dsh web 上游（支持动态解析）
 * @param {object} opts.settings createSettings() 返回值
 * @param {string} opts.sessionKey 进程级会话密钥
 * @param {() => string} opts.launchToken 从 DSH connection 服务取一次性启动 token
 * @param {(authority:string)=>string} opts.upstreamCookie 桌面直连时签发的 dsh-auth cookie
 * @param {() => {host:string,port:number}} opts.resolveUpstream 每次请求解析最新上游（桌面端口变化时用）
 * @param {string} opts.mobileDir PWA 静态目录
 * @param {(msg:string)=>void} opts.log 日志
 */
export function createGatewayProxy({
  port = 3082,
  host = '0.0.0.0',
  upstream = { host: '127.0.0.1', port: 3080 },
  settings,
  sessionKey,
  launchToken = () => '',
  upstreamCookie = () => '',
  resolveUpstream = null,
  onUpstreamError = () => {},
  isPublicHostAllowed = () => true,
  mobileDir = fileURLToPath(new URL('../mobile/', import.meta.url)),
  log = () => {},
  injection = MOBILE_INJECTION,
  rateLimit = {},
  heartbeat = {},
  routes = {},
} = {}) {
  const limiter = createRateLimiter(rateLimit);
  const authCookieNames = new Set();
  const sockets = new Set();
  const upstreamSockets = new Set();
  let lastUpstreamErrorLogAt = 0;  // 上游连接错误日志节流（WS 重连风暴下避免刷屏）

  function currentUpstream() {
    try {
      if (resolveUpstream) {
        const resolved = resolveUpstream();
        if (resolved && resolved.port) return resolved;
      }
    } catch { /* 回退到创建时的上游 */ }
    return typeof upstream === 'function' ? upstream() : upstream;
  }

  function upstreamHeaders(req, authority, clientKind) {
    const headers = { ...req.headers };
    // 把网关判定的真实来源带给 DSH Web 插件 RPC：插件不能只看改写后的 loopback Host。
    // 由网关覆盖写入，客户端自带的同名头不可信。
    headers['x-dsh-link-client-kind'] = clientKind || 'loopback';
    headers.host = authority;
    headers.origin = `http://${authority}`;
    headers.referer = `http://${authority}/`;
    headers['sec-fetch-site'] = 'same-origin';
    headers['accept-encoding'] = 'identity';
    // 桌面直连：手机侧没有 DSH 的 dsh-auth cookie，用本地持久密钥签一个，
    // 绑定改写后的 loopback authority。web profile 模式仍用一次性 launch token。
    try {
      const desktopCookie = upstreamCookie(authority);
      if (desktopCookie) {
        const kept = String(headers.cookie || '').split(';')
          .map((x) => x.trim())
          .filter((x) => x && !/^dsh-auth-/i.test(x));
        kept.push(desktopCookie);
        headers.cookie = kept.join('; ');
      }
    } catch { /* 签名失败时不注入，保持原行为 */ }
    delete headers['cf-connecting-ip'];
    delete headers['x-forwarded-for'];
    delete headers['x-forwarded-host'];
    delete headers['x-forwarded-proto'];
    return headers;
  }

  async function serveStatic(req, res, pathname) {
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); res.end(); return; }
    const clean = normalize(pathname).replace(/^([/\\]|\.\.[/\\])+/, '');
    let file = join(mobileDir, clean || 'index.html');
    try {
      const info = await stat(file);
      if (info.isDirectory()) file = join(file, 'index.html');
      const body = await readFile(file);
      const ext = extname(file).toLowerCase();
      res.writeHead(200, {
        'content-type': MIME[ext] || 'application/octet-stream',
        // PWA 脚本/样式更新后必须立刻可被重新校验，避免旧入口脚本长期残留。
        'cache-control': ['.html', '.js', '.css', '.webmanifest'].includes(ext)
          ? 'no-cache' : 'public, max-age=3600',
      });
      res.end(req.method === 'HEAD' ? undefined : body);
    } catch {
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('not found');
    }
  }

  const server = createServer((req, res) => {
    void (async () => {
      try {
        // HTTP/1.0 无 Host 时 fail closed：空 Host 不能借 loopback 分类绕过认证。
        if (!String(req.headers.host ?? '').trim()) {
          res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' });
          res.end('missing Host header');
          return;
        }
        const rawUrl = req.url || '/';
        let pathname = '/';
        try { pathname = new URL(rawUrl, 'http://x').pathname; } catch { /* ignore */ }

        // PWA 静态入口（配对首页），不需要密码；配对后才拿到带 token 的地址。
        if (pathname === '/app' || pathname.startsWith('/app/')) {
          await serveStatic(req, res, pathname === '/app' ? '/index.html' : pathname.slice(4));
          return;
        }

        const host = policyHost(req, String(req.headers.host ?? ''));
        const hostKind = classifyHost(host);
        // 公网入口只允许当前隧道域名/配置域名；直接拿 IP 或伪造域名访问网关一律拒绝。
        if (hostKind === 'public' && !isPublicHostAllowed(host)) {
          res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
          res.end('public host not allowed');
          return;
        }

        // 局域网关闭时，探测类 API（health/upstream）对局域网来源关闭，避免手机误显示在线。
        // 但控制台/登录/RPC 必须保留，否则手机端一旦关闭局域网就再也打不开设置页。
        // loopback（含隧道回连）与公网不受此开关影响。
        if (hostKind === 'lan' && !settings.lanEnabled
          && pathname.startsWith('/dsh-link/') && !LAN_MANAGEMENT_PATHS.has(pathname)) {
          res.writeHead(403, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
          res.end(disabledPageHtml());
          return;
        }

        // 管理接口与 ?token= 直达共用同一套限速，避免从这里无限次猜 PIN。
        if (PROTECTED_MANAGEMENT_PATHS.has(pathname) && hostKind !== 'loopback') {
          const ip = clientIp(req);
          const state = limiter.status(ip, hostKind);
          if (state.locked) {
            if (pathname === '/dsh-link/admin') {
              writeUnauthorized(res, { isPublic: hostKind === 'public', error: 'locked', retryAfter: state.retryAfter });
            } else {
              res.writeHead(429, {
                'content-type': 'application/json; charset=utf-8',
                'cache-control': 'no-store',
                'retry-after': String(state.retryAfter),
              });
              res.end('{"error":"locked"}');
            }
            return;
          }
          const guard = checkAccess(req, { host, sessionKey, settings, requireAuth: true });
          if (!guard.ok) {
            let mayGuess = false;
            try { mayGuess = new URL(rawUrl, 'http://x').searchParams.has('token'); } catch { /* ignore */ }
            if (mayGuess && submittedToken(rawUrl) !== guard.token) {
              limiter.record(ip, hostKind);
              log(`dsh-link: bad management ?token= from ${ip}`);
            }
          } else {
            limiter.clear(ip, hostKind);
          }
        }

        // 额外注册的本地路由（status / RPC / health），由 service 层提供。
        if (routes[pathname]) {
          // 把策略 Host 传给路由，避免管理接口自行解析可伪造的 Host 头。
          await routes[pathname](req, res, { host, hostKind, limiter, ip: clientIp(req) });
          return;
        }

        // 局域网总开关：拦普通代理请求，但保留管理入口供手机重新开启。
        if (hostKind === 'lan' && !settings.lanEnabled && !LAN_MANAGEMENT_PATHS.has(pathname)) {
          res.writeHead(403, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
          res.end(disabledPageHtml());
          return;
        }

        const access = checkAccess(req, { host, sessionKey, settings });
        const ip = clientIp(req);

        // 登录提交：限速 → 校验 → 种持久 cookie → 回首页。
        if (pathname === '/dsh-link-login' && req.method === 'POST') {
          const state = limiter.status(ip, hostKind);
          if (state.locked) {
            writeUnauthorized(res, { isPublic: hostKind === 'public', error: 'locked', retryAfter: state.retryAfter });
            return;
          }
          let body = '';
          for await (const chunk of req) {
            body += chunk;
            if (body.length > 1024) { req.destroy(); return; }
          }
          const final = limiter.status(ip, hostKind);
          if (final.locked) {
            writeUnauthorized(res, { isPublic: hostKind === 'public', error: 'locked', retryAfter: final.retryAfter });
            return;
          }
          let submitted = '';
          let nextPath = '/';
          try {
            const form = new URLSearchParams(body);
            submitted = form.get('token') || '';
            nextPath = form.get('next') || '/';
          } catch { /* ignore */ }
          // 只允许站内相对路径，避免把登录页变成开放重定向；回跳里也不保留 PIN。
          nextPath = stripAuthToken(nextPath);
          if (!/^\/(?!\/)/.test(nextPath) || nextPath.includes('\\') || nextPath.startsWith('/dsh-link-login')) {
            nextPath = '/';
          }
          if (checkPin(submitted, { host, settings })) {
            limiter.clear(ip, hostKind);
            res.writeHead(302, {
              location: nextPath === '/' ? '/?dsh-link-auth=1' : nextPath,
              'set-cookie': sessionCookie(access.token, sessionKey, hostKind, settings.getCredentialEpoch?.(hostKind) ?? 0),
              'cache-control': 'no-store',
            });
            res.end();
          } else {
            limiter.record(ip, hostKind);
            log(`dsh-link: login failed from ${ip}`);
            writeUnauthorized(res, { isPublic: hostKind === 'public', error: 'wrong', next: nextPath });
          }
          return;
        }

        if (!access.ok) {
          let mayGuess = false;
          try { mayGuess = new URL(rawUrl, 'http://x').searchParams.has('token'); } catch { /* ignore */ }
          const state = limiter.status(ip, hostKind);
          if (state.locked) {
            writeUnauthorized(res, { isPublic: hostKind === 'public', error: 'locked', retryAfter: state.retryAfter });
            return;
          }
          if (mayGuess && submittedToken(rawUrl) !== access.token) {
            limiter.record(ip, hostKind);
            log(`dsh-link: bad ?token= from ${ip}`);
          }
          writeUnauthorized(res, { isPublic: hostKind === 'public', next: rawUrl });
          return;
        }
        limiter.clear(ip, hostKind);

        // ?token= 直达：在首个响应上种 cookie，后续子资源与 WS 自动携带。
        if (access.rawToken) {
          const originalWriteHead = res.writeHead.bind(res);
          let patched = false;
          res.writeHead = (code, headers = {}) => {
            if (!patched) {
              patched = true;
              const upstreamCookies = headers['set-cookie'];
              const cookies = Array.isArray(upstreamCookies)
                ? upstreamCookies.slice()
                : upstreamCookies ? [upstreamCookies] : [];
              // 不能覆盖上游 DSH Web 的登录 cookie，否则它会一直 303 回首页。
              // 从 file:// 首页发起的顶层导航会被 Chromium 视作跨站，Strict cookie
              // 在重定向后的请求里不会发送，因此把 DSH 登录 cookie 放宽到 Lax。
              for (let i = 0; i < cookies.length; i += 1) {
                if (/^dsh-auth-/i.test(cookies[i])) {
                  cookies[i] = cookies[i].replace(/SameSite=Strict/i, 'SameSite=Lax');
                }
              }
              cookies.push(sessionCookie(access.token, sessionKey, hostKind, settings.getCredentialEpoch?.(hostKind) ?? 0));
              headers = { ...headers, 'set-cookie': cookies };
            }
            return originalWriteHead(code, headers);
          };
        }

        // 桌面进程重启后，第一次请求可能命中旧端口/旧密钥，上游回 401。
        // 直接把 401 透传给用户会出现「第一次打开报认证失败、再打开又好了」。
        // 桌面 Web 重启需要时间，单次重试可能仍落在窗口里，因此做几次带短退避的重试；
        // 每次都先等待重发现完成并重新签发 cookie，再转发到最新上游（仅幂等请求）。
        const maxAuthRetries = 3;
        const canRetryAuth = !!resolveUpstream && (req.method === 'GET' || req.method === 'HEAD');
        let authRetries = 0;
        let currentProxyReq = null;
        res.on('close', () => { if (currentProxyReq && !res.writableEnded) currentProxyReq.destroy(); });

        const forward = () => {
          // 每次取最新上游：桌面进程重启换端口时，这里会读到重发现后的地址。
          const activeUpstream = currentUpstream();
          const authority = `${activeUpstream.host}:${activeUpstream.port}`;
          let upstreamPath = stripAuthToken(stripDesktopMarkers(rawUrl));
          if (pathname === '/' && new URL(upstreamPath, 'http://x').searchParams.has('dsh-link-auth')) {
            upstreamPath = withLaunchToken(upstreamPath, 'GET', req.headers.cookie, launchToken());
          } else {
            upstreamPath = withLaunchToken(upstreamPath, req.method, req.headers.cookie, launchToken());
          }
          const proxyReq = httpRequest({
            hostname: activeUpstream.host,
            port: activeUpstream.port,
            method: req.method,
            path: upstreamPath,
            headers: upstreamHeaders(req, authority, hostKind),
          }, (proxyRes) => {
            if (proxyRes.statusCode === 401 && canRetryAuth && authRetries < maxAuthRetries) {
              authRetries += 1;
              proxyRes.resume();
              void Promise.resolve(onUpstreamError())
                .catch(() => {})
                .then(() => new Promise((r) => setTimeout(r, 120 * authRetries)))
                .finally(forward);
              return;
            }
            const headers = { ...proxyRes.headers };
            const isHtml = /(^|\/)html/i.test(String(headers['content-type'] || ''));
            const compressed = /(gzip|br|deflate)/i.test(String(headers['content-encoding'] || ''));
            const shouldInject = !!injection && isHtml && !compressed;
            // 只放宽需要注入脚本的 HTML 的 CSP（加 nonce）；其它资源与 XFO 原样保留。
            let nonce = '';
            if (shouldInject) {
              nonce = randomBytes(12).toString('base64url');
              for (const key of Object.keys(headers)) {
                if (/^content-security-policy/i.test(key)) headers[key] = cspWithNonce(headers[key], nonce);
              }
              delete headers['content-length'];
            }
            res.writeHead(proxyRes.statusCode || 502, headers);
            const chunks = shouldInject ? [] : null;
            proxyRes.on('data', (chunk) => {
              if (chunks) chunks.push(chunk);
              else res.write(chunk);
            });
            proxyRes.on('end', () => {
              if (chunks) {
                const tagged = injection.replace(/<script\b/gi, `<script nonce="${nonce}"`);
                res.end(injectIntoHtml(Buffer.concat(chunks), tagged));
              } else {
                res.end();
              }
            });
            proxyRes.on('error', () => res.end());
          });
          proxyReq.on('error', (err) => {
            const now = Date.now();
            if (now - lastUpstreamErrorLogAt > 10_000) {
              lastUpstreamErrorLogAt = now;
              log(`dsh-link: upstream error ${err?.message || err}`);
            }
            // 桌面进程可能刚重启换了端口：连接失败时立即触发一次重发现。
            if (resolveUpstream) void Promise.resolve(onUpstreamError()).catch(() => {});
            if (!res.headersSent) {
              res.writeHead(502, {
                'content-type': 'text/html; charset=utf-8',
                'cache-control': 'no-store',
              });
              res.end(upstreamErrorHtml(activeUpstream.port));
            }
          });
          currentProxyReq = proxyReq;
          req.pipe(proxyReq);
        };
        forward();
      } catch (err) {
        log(`dsh-link: proxy failure ${err?.message || err}`);
        if (!res.headersSent) res.writeHead(500, { 'content-type': 'text/plain; charset=utf-8' });
        res.end('gateway error');
      }
    })();
  });

  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    // 关键：客户端（手机 WebView / 探测脚本）连接被 RST 时会触发 socket 的
    // 'error'（ECONNRESET / EPIPE）。Node 对未监听的 'error' 事件会直接 throw，
    // 导致整个网关进程崩溃。挂一个无害处理器即可，连接清理交给 'close'。
    socket.on('error', () => { /* client disconnect; ignore */ });
  });

  // WebSocket 透传：DSH 的事件流 / RPC 都走这里，必须原样转发。
  server.on('upgrade', (req, clientSocket, head) => {
    try {
      const rawHost = String(req.headers.host ?? '');
      if (!rawHost.trim()) {
        clientSocket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
        clientSocket.destroy();
        return;
      }
      const host = policyHost(req, rawHost);
      const hostKind = classifyHost(host);
      if (hostKind === 'public' && !isPublicHostAllowed(host)) {
        clientSocket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
        clientSocket.destroy();
        return;
      }
      // 局域网总开关必须同时管住 HTTP 和 WebSocket，否则关闭后 DSH 事件流仍可透传。
      if (hostKind === 'lan' && !settings.lanEnabled) {
        clientSocket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
        clientSocket.destroy();
        return;
      }
      const ip = clientIp(req);
      const state = limiter.status(ip, hostKind);
      if (state.locked) {
        clientSocket.write(`HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\nRetry-After: ${state.retryAfter}\r\nContent-Length: 0\r\n\r\n`);
        clientSocket.destroy();
        return;
      }
      const access = checkAccess(req, { host, sessionKey, settings });
      if (!access.ok) {
        // WS 握手此前绕过限速，是 PIN 爆破的高危入口；?token= 失败同样计数。
        const url = req.url || '/';
        if (hasQueryToken(url) && submittedToken(url) !== access.token) limiter.record(ip, hostKind);
        clientSocket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
        clientSocket.destroy();
        return;
      }
      limiter.clear(ip, hostKind);
      const activeUpstream = currentUpstream();
      const authority = `${activeUpstream.host}:${activeUpstream.port}`;
      const path = withLaunchToken(stripAuthToken(stripDesktopMarkers(req.url || '/')), 'GET', req.headers.cookie, launchToken());
      const headers = upstreamHeaders(req, authority, hostKind);
      // WS 握手不能带 identity 压缩声明；保留协议相关头。
      delete headers['accept-encoding'];
      headers.upgrade = 'websocket';
      headers.connection = 'Upgrade';
      const upReq = httpRequest({ hostname: activeUpstream.host, port: activeUpstream.port, method: 'GET', path, headers });
      upReq.on('upgrade', (upRes, upSocket, upHead) => {
        upstreamSockets.add(upSocket);
        upSocket.on('close', () => upstreamSockets.delete(upSocket));
        let raw = `HTTP/1.1 ${upRes.statusCode || 101} ${upRes.statusMessage || 'Switching Protocols'}\r\n`;
        for (const [k, v] of Object.entries(upRes.headers)) {
          if (Array.isArray(v)) for (const item of v) raw += `${k}: ${item}\r\n`;
          else if (v !== undefined) raw += `${k}: ${v}\r\n`;
        }
        raw += '\r\n';
        clientSocket.write(raw);
        if (upHead?.length) clientSocket.write(upHead);
        if (head?.length) upSocket.write(head);
        upSocket.pipe(clientSocket);
        clientSocket.pipe(upSocket);
        attachHeartbeat(clientSocket, heartbeat);
        const cleanup = () => { upSocket.destroy(); clientSocket.destroy(); };
        clientSocket.on('close', cleanup);
        upSocket.on('close', cleanup);
        clientSocket.on('error', () => upSocket.destroy());
        upSocket.on('error', () => clientSocket.destroy());
      });
      // 上游拒绝升级（401/404/500 等）时 Node 触发 response 而不是 upgrade。
      // 不处理会让手机 WebSocket 一直挂在握手阶段，表现为“连接中/空白页”。
      upReq.on('response', (proxyRes) => {
        proxyRes.resume();
        if (clientSocket.destroyed) return;
        let raw = `HTTP/1.1 ${proxyRes.statusCode || 502} ${proxyRes.statusMessage || 'Bad Gateway'}\r\n`;
        for (const [key, value] of Object.entries(proxyRes.headers)) {
          if (Array.isArray(value)) for (const item of value) raw += `${key}: ${item}\r\n`;
          else if (value !== undefined) raw += `${key}: ${value}\r\n`;
        }
        raw += 'Connection: close\r\n\r\n';
        clientSocket.end(raw);
      });
      upReq.on('error', () => clientSocket.destroy());
      upReq.end();
    } catch {
      clientSocket.destroy();
    }
  });

  function listen() {
    return new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, host, () => {
        server.off('error', reject);
        resolve({ port: server.address().port });
      });
    });
  }
  function close() {
    for (const socket of sockets) socket.destroy();
    for (const socket of upstreamSockets) socket.destroy();
    return new Promise((resolve) => server.close(() => resolve()));
  }
  return { server, listen, close, authCookieNames };
}

function submittedToken(rawUrl) {
  try { return new URL(rawUrl, 'http://x').searchParams.get('token') || ''; } catch { return ''; }
}
