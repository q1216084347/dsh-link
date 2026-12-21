// 网关服务编排：代理 + 隧道 + 状态/控制接口 + 二维码。

import { createConnection } from 'node:net';
import { createSettings, dshHome, lanAddresses, randomSessionKey, classifyHost, policyHost, checkAccess, checkPin, corsHeaders, hostName, loginPageHtml } from './core.js';
import { createGatewayProxy } from './proxy.js';
import { createTunnelManager } from './tunnel.js';
import { qrDataUrl } from './qr.js';
import { discoverDesktopWeb, readBrowserSecret, signDesktopCookie, verifyDesktopWeb } from './desktop-web.js';

export const LINK_RPC_CHANNEL = '/dsh-link';
export const LINK_ENDPOINTS = Object.freeze({
  status: 'link.status',
  tunnelStart: 'tunnel.start',
  tunnelStop: 'tunnel.stop',
  tunnelSetConfig: 'tunnel.setConfig',
  lanSetEnabled: 'lan.setEnabled',
  lanAuthSetEnabled: 'lanAuth.setEnabled',
  reset: 'link.reset',
});

function ok(value) { return { ok: true, value }; }
function fail(message) { return { ok: false, error: { code: 'bad-request', message, details: { issues: [{ message }] } } }; }

/** 所有插入到控制台 HTML 的动态值都要转义，避免隧道配置/错误信息变成可执行标记。 */
function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[c]);
}

/** 内联 <script> 里的 JSON 字面量：同时转义 HTML 结束标签与属性引号，避免注入。 */
function js(value) {
  return JSON.stringify(value ?? null)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/'/g, '\\u0027');
}

/** 只做本机 TCP 探测，不读业务数据，用来判断桌面 DSH Web 是否可代理。 */
function probeUpstream(port, timeoutMs = 900) {
  return new Promise((resolve) => {
    const socket = createConnection({ host: '127.0.0.1', port });
    let done = false;
    const finish = (value) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve(value);
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
  });
}

export function createDshLinkService({
  home = dshHome(),
  port,
  dshPort = 3080,
  host = '0.0.0.0',
  launchToken = () => '',
  log = () => {},
  sessionKey = randomSessionKey(),
  settings: givenSettings = null,
  injection,
  mobileDir,
  desktop = false,
  desktopResolver = null,
  rateLimit = {},
  rotateOnStart = true,
  securityAutoStop = true,
  attackCooldownMs = 60_000,
} = {}) {
  const settings = givenSettings || createSettings(home);
  const listenPort = port || settings.proxyPort;

  // 桌面直连：手机 -> 网关 -> 桌面 Desktop 进程自身的 Web 服务。
  // 端口随桌面进程启动而变，这里维护一个可自动重发现的上游解析器。
  let desktopWeb = null;       // { port, authority, secret }
  let desktopTimer = null;
  let desktopRetryTimer = null;
  let desktopRetryCount = 0;
  let desktopReady = false;
  let resolveInFlight = null;   // 合并并发重发现，避免 WS 重连风暴下反复全端口扫描
  let lastFailureLogAt = 0;     // 失败日志节流，避免刷屏
  const fallbackPort = dshPort;

  function activeDshPort() { return desktopWeb?.port || fallbackPort; }

  // DSH 重启时可能比网关晚几十秒才写好凭据/启动 Web。失败后先快速重试几次，
  // 而不是干等 20 秒定时轮询——否则用户会看到一段 ECONNREFUSED 空窗。
  function clearQuickRetry() {
    if (desktopRetryTimer) { clearTimeout(desktopRetryTimer); desktopRetryTimer = null; }
    desktopRetryCount = 0;
  }

  function scheduleQuickRetry() {
    if (desktopRetryTimer || desktopRetryCount >= 5) return;
    desktopRetryCount += 1;
    const delay = desktopRetryCount <= 2 ? 2000 : 4000;
    desktopRetryTimer = setTimeout(() => {
      desktopRetryTimer = null;
      void resolveDesktopWeb().catch((err) => log(`dsh-link: 快速重发现桌面 Web 失败 ${err?.message || err}`));
    }, delay);
    desktopRetryTimer.unref?.();
  }

  // 手机 WebSocket 频繁重连会不断触发 onUpstreamError → resolveDesktopWeb。
  // 并发合并：同一时刻的重发现只跑一次；成功日志只在端口/状态真正变化时打印。
  function resolveDesktopWeb() {
    if (!desktop) return Promise.resolve(false);
    if (resolveInFlight) return resolveInFlight;
    resolveInFlight = doResolveDesktopWeb().finally(() => { resolveInFlight = null; });
    return resolveInFlight;
  }

  async function doResolveDesktopWeb() {
    const wasReady = desktopReady;
    const oldPort = desktopWeb?.port;
    let ok = false;
    if (desktopResolver) {
      const injected = await desktopResolver();
      if (injected) {
        desktopWeb = { port: injected.port, authority: injected.authority || `127.0.0.1:${injected.port}`, secret: injected.secret };
        ok = true;
      }
    } else {
      // 桌面进程重启可能更换浏览器会话密钥，凭据文件是权威来源，每次重发现都重读，
      // 不能一直复用缓存的旧 secret，否则重签的 cookie 会持续被上游判为 401。
      const secret = await readBrowserSecret(home).catch(() => null) || desktopWeb?.secret || null;
      if (!secret) {
        log('dsh-link: 桌面直连缺少浏览器会话密钥');
      } else if (desktopWeb?.port && await verifyDesktopWeb(desktopWeb.port, secret)) {
        // 端口仍有效：只刷新 secret，不扫端口、不打日志。
        desktopWeb = { ...desktopWeb, secret };
        ok = true;
      } else {
        // 传静默 log：发现逻辑内部的「已发现/密钥被拒/未发现」由本层统一按需输出，
        // 避免每次 WS 重连都刷屏。真正的失败诊断下面节流打印。
        const found = await discoverDesktopWeb({ home, secret, excludePorts: [listenPort], log: () => {} });
        if (found && found.verified && found.secret) {
          desktopWeb = { port: found.port, authority: found.authority, secret: found.secret };
          ok = true;
        }
      }
    }

    desktopReady = ok;
    if (ok) {
      clearQuickRetry();
      // 只在「从离线恢复」或「端口变化」时打印，避免稳定状态下反复刷屏。
      if (!wasReady || oldPort !== desktopWeb.port) {
        log(`dsh-link: 桌面直连已就绪 :${desktopWeb.port}（与桌面界面同进程，实时同步）`);
      }
    } else {
      scheduleQuickRetry();
      const now = Date.now();
      if (now - lastFailureLogAt > 10_000) {
        lastFailureLogAt = now;
        log('dsh-link: 桌面 DSH Web 暂不可达，正在后台重发现（局域网/已连接会话不受影响）');
      }
    }
    return ok;
  }

  function watchDesktopWeb() {
    if (!desktop || desktopTimer) return;
    desktopTimer = setInterval(() => {
      void resolveDesktopWeb().catch((err) => log(`dsh-link: 重发现桌面 Web 失败 ${err?.message || err}`));
    }, 20_000);
    desktopTimer.unref?.();
  }
  const tunnel = createTunnelManager({
    port: listenPort,
    settings,
    log,
    onReady: (mode, url) => {
      // 自动轮换，但日志绝不写完整密码；控制台是唯一展示明文的地方。
      if (mode === 'quick') settings.rotatePublicPin();
      log(`dsh-link: public access ready (${mode}) ${url || ''} (PIN auto-rotated)`);
    },
  });

  let proxy = null;
  let startedAt = null;
  let publicIsolating = false;
  let cooldownTimer = null;
  let disposed = false;

  // 公网只认当前隧道域名或已配置的命名域名，避免任意 Host 头把公网策略引到自身。
  function publicHostAllowed(rawHost) {
    const host = hostName(rawHost);
    if (!host) return false;
    try {
      const active = tunnel.status().url;
      if (active && new URL(active).hostname === host) return true;
    } catch { /* ignore */ }
    return settings.tunnelMode === 'named' && settings.tunnelHostname === host;
  }

  /**
   * 爆破防护按入口隔离：
   * - 公网爆破只关闭公网隧道、立即轮换公网密码，冷却后自动恢复；本机/局域网管理面保持在线。
   * - 局域网爆破只封禁来源 IP（限速器已完成），网关与公网都不受影响。
   * 这样攻击者拿不到 Kill Switch，也仍会被挡在门外。
   */
  async function isolatePublicEntry(detail = {}) {
    if (publicIsolating || disposed) return;
    publicIsolating = true;
    settings.setSecurityLock({
      reason: detail.reason || '公网入口检测到连续认证失败',
      count: detail.count || 0,
      scope: 'public',
    });
    log(`dsh-link: 公网入口疑似爆破，已隔离公网并轮换密码（来源 ${detail.ip || '-'}）`);
    try { await tunnel.stop({ wait: false, delayMs: 900 }); } catch { /* 隧道可能未启动 */ }
    // 攻击隔离必须让旧会话立即失效：先 bump 代数再换密码。
    // 快速隧道启动时的自动轮换不 bump，避免把正常登录用户踢下线。
    settings.bumpCredentialEpoch('public');
    settings.rotatePublicPin();
    if (cooldownTimer) clearTimeout(cooldownTimer);
    cooldownTimer = setTimeout(async () => {
      cooldownTimer = null;
      try {
        await tunnel.start({ wait: false });
        settings.bumpCredentialEpoch('public');
        settings.rotatePublicPin();
        settings.clearSecurityLock();
        log('dsh-link: 公网入口已自动恢复，密码再次轮换');
      } catch (err) {
        log(`dsh-link: 公网恢复失败 ${err?.message || err}`);
      } finally {
        publicIsolating = false;
      }
    }, Math.max(5_000, Number(attackCooldownMs) || 60_000));
    cooldownTimer.unref?.();
  }

  function handleAttack(info = {}) {
    if (info.kind === 'public') void isolatePublicEntry(info);
    else log(`dsh-link: 局域网来源 ${info.ip || '-'} 连续认证失败，已按 IP 封禁`);
  }

  // 管理路由必须复用 proxy 层算好的策略 Host。Host 头可伪造，直接用 req.headers.host
  // 会让局域网/公网访问者伪装成 loopback 绕过密码校验。
  function routeContext(req, ctx) {
    const host = ctx?.host || policyHost(req, String(req.headers.host ?? ''));
    return { host, kind: classifyHost(host) };
  }

  const proxyRoutes = {
    '/dsh-link/health': (req, res, ctx) => {
      // 探测结果不含敏感信息；只回显已知来源，绝不返回 '*'。
      res.writeHead(200, {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
        ...corsHeaders(req, { host: ctx?.host || '' }),
      });
      res.end(JSON.stringify({ ok: true, service: 'dsh-link', uptime: startedAt ? Date.now() - startedAt : 0 }));
    },
    '/dsh-link/upstream': (req, res, ctx) => {
      void (async () => {
        const port = activeDshPort();
        const reachable = await probeUpstream(port);
        res.writeHead(200, {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': 'no-store',
          ...corsHeaders(req, { host: ctx?.host || '' }),
        });
        // 探测接口只回答是否可达，不泄露上游端口与同步模式。
        res.end(JSON.stringify({ ok: reachable }));
      })();
    },
    // 配对时预校验密码：不种 cookie、不放行代理，只回答密码是否正确。
    '/dsh-link/verify': (req, res, ctx) => {
      void (async () => {
        const { host, kind, limiter, ip } = ctx || {};
        const cors = corsHeaders(req, { host: host || '', sensitive: true });
        const json = (status, body, extra = {}) => {
          res.writeHead(status, {
            'content-type': 'application/json; charset=utf-8',
            'cache-control': 'no-store',
            ...cors,
            ...extra,
          });
          res.end(JSON.stringify(body));
        };
        if (req.method === 'OPTIONS') {
          json(204, {}, {
            'access-control-allow-methods': 'POST, OPTIONS',
            'access-control-allow-headers': 'content-type',
          });
          return;
        }
        if (req.method !== 'POST') { json(405, { error: 'method-not-allowed' }); return; }
        const guard = limiter?.status(ip, kind || 'lan') || { locked: false, retryAfter: 0 };
        if (guard.locked) {
          json(429, { error: 'locked', retryAfter: guard.retryAfter }, { 'retry-after': String(guard.retryAfter) });
          return;
        }
        let body = '';
        for await (const chunk of req) {
          body += chunk;
          if (body.length > 1024) { req.destroy(); return; }
        }
        const final = limiter?.status(ip, kind || 'lan') || guard;
        if (final.locked) {
          json(429, { error: 'locked', retryAfter: final.retryAfter }, { 'retry-after': String(final.retryAfter) });
          return;
        }
        let submitted = '';
        try { submitted = new URLSearchParams(body).get('token') || ''; } catch { /* ignore */ }
        if (checkPin(submitted, { host, settings })) {
          limiter?.clear(ip, kind || 'lan');
          json(200, { ok: true });
        } else {
          // 必须带上真实入口：公网配对失败要计入公网攻击阈值，否则公网爆破
          // 只会落到 LAN 桶，无法触发隔离与密码轮换。
          limiter?.record(ip, kind || 'lan');
          log(`dsh-link: bad verify PIN from ${ip}`);
          json(401, { ok: false, error: 'invalid-pin' });
        }
      })();
    },
    '/dsh-link/status': (req, res, ctx) => {
      void (async () => {
        try {
          const { host, kind } = routeContext(req, ctx);
          const access = checkAccess(req, { host, sessionKey, settings, requireAuth: true });
          if (kind !== 'loopback' && !access.ok) {
            res.writeHead(401, { 'content-type': 'application/json; charset=utf-8' });
            res.end('{"error":"unauthorized"}');
            return;
          }
          res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
          res.end(JSON.stringify(await status(true, sensitiveFor(kind), lanLocalFor(kind))));
        } catch (err) {
          res.writeHead(500, { 'content-type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: err?.message || String(err) }));
        }
      })();
    },
    '/dsh-link/rpc': (req, res, ctx) => {
      void (async () => {
        try {
          const { host, kind } = routeContext(req, ctx);
          const access = checkAccess(req, { host, sessionKey, settings, requireAuth: true });
          if (kind !== 'loopback' && !access.ok) {
            res.writeHead(401, { 'content-type': 'application/json; charset=utf-8' });
            res.end('{"error":"unauthorized"}');
            return;
          }
          let body = '';
          for await (const chunk of req) {
            body += chunk;
            if (body.length > 64 * 1024) { res.writeHead(413); res.end(); return; }
          }
          const parsed = JSON.parse(body || '{}');
          const result = await rpcHandler(parsed.method, parsed.payload || {}, {
            host, kind, sensitive: sensitiveFor(kind), lanLocal: lanLocalFor(kind),
          });
          res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
          res.end(JSON.stringify({ rpcId: parsed.rpcId || null, result }));
        } catch (err) {
          res.writeHead(400, { 'content-type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: err?.message || String(err) }));
        }
      })();
    },
    '/dsh-link/admin': (req, res, ctx) => {
      void (async () => {
        const { host, kind } = routeContext(req, ctx);
        const access = checkAccess(req, { host, sessionKey, settings, requireAuth: true });
        // 控制台会显示密码和开关，非本机访问始终必须先通过密码验证，
        // 即使普通局域网访问已关闭密码验证，也不能让任意 LAN 设备读到公网密码。
        if (kind !== 'loopback' && !access.ok) {
          res.writeHead(401, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
          res.end(loginPageHtml({ isPublic: kind === 'public', next: '/dsh-link/admin' }));
          return;
        }
        const local = lanLocalFor(kind);
        const s = await status(true, sensitiveFor(kind), local);
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
        res.end(adminHtml(s, sensitiveFor(kind), local));
      })();
    },
  };

  // 连接地址与二维码只放入口地址，绝不携带密码；密码必须单独输入。
  function makeUrl(address) {
    return new URL(`http://${address}:${listenPort}/`).toString();
  }

  async function status(includeQr = true, sensitive = true, lanLocal = true) {
    const lanPin = settings.getLanPin();
    const publicPin = settings.getPublicPin();
    const addresses = lanAddresses().map((x) => x.address);
    const lanUrl = addresses.length ? makeUrl(addresses[0]) : null;
    const t = tunnel.status();
    // 关闭已发起后不再展示旧公网地址，避免二维码/链接指向即将消失的入口。
    const publicUrl = t.url && t.phase !== 'stopping' ? `${t.url.replace(/\/$/, '')}/` : null;
    const currentPort = activeDshPort();
    const dshWebReachable = desktop ? desktopReady : await probeUpstream(currentPort);
    const s = {
      service: 'dsh-link',
      proxyRunning: !!proxy,
      proxyPort: listenPort,
      dshPort: desktop ? (desktopWeb?.port || null) : currentPort,
      dshMode: desktop ? 'desktop' : 'web',
      desktopReady,
      dshWebReachable,
      lanEnabled: settings.lanEnabled,
      lanAuthEnabled: settings.lanAuthEnabled,
      lanAddresses: addresses,
      lanUrl,
      lanPin,
      publicPin,
      tunnel: t,
      publicUrl,
      tunnelConfig: {
        mode: settings.tunnelMode,
        hostname: settings.tunnelHostname,
        tokenSet: !!settings.tunnelToken,
      },
      uptime: startedAt ? Date.now() - startedAt : 0,
      security: {
        autoStopEnabled: securityAutoStop,
        stopping: publicIsolating,
        lastLock: settings.getLastSecurityLock(),
      },
    };
    if (!sensitive) {
      // LAN 关闭密码验证时，即使管理页已登录也不暴露公网密码、地址与隧道配置。
      s.lanPin = '';
      s.publicPin = '';
      s.lanQr = null;
      s.publicQr = null;
      s.publicUrl = null;
      // tunnel.url 是同一条公网地址的另一个出口，必须一起抹掉；phase/error 保留供轮询。
      s.tunnel = { ...t, url: null };
      s.tunnelConfig = { mode: s.tunnelConfig.mode, hostname: '', tokenSet: false };
    }
    // 局域网密码属于本机机密：任何网络来源（LAN 或公网）都不返回，
    // 即使已通过密码登录控制台 / 设置页。只有坐到电脑本机的 loopback 能看到。
    if (!lanLocal) {
      s.lanPin = '';
      s.lanUrl = null;
      s.lanQr = null;
      s.lanAddresses = [];
    }
    if (includeQr) {
      if (sensitive && lanLocal && lanUrl) s.lanQr = await qrDataUrl(lanUrl);
      if (sensitive && publicUrl) s.publicQr = await qrDataUrl(publicUrl);
    }
    return s;
  }

  function sensitiveFor(kind) {
    return kind === 'loopback' || kind === 'public' || settings.lanAuthEnabled;
  }

  /** LAN 密码只对本机（loopback）可见，网络来源一律隐藏。 */
  function lanLocalFor(kind) {
    return kind === 'loopback';
  }

  async function rpcHandler(endpoint, payload = {}, ctx = {}) {
    const sensitive = ctx.sensitive !== false;
    // 进程内调用（CLI / 插件本机 RPC）视为本机；网络入口必须显式传入 lanLocal=false。
    const lanLocal = ctx.lanLocal !== false;
    try {
      switch (endpoint) {
        case LINK_ENDPOINTS.status: return ok(await status(true, sensitive, lanLocal));
        case LINK_ENDPOINTS.tunnelStart: {
          if (payload.disclaimer !== true) return fail('开启公网前请先勾选安全免责声明');
          // 非阻塞启动：控制台立即拿到 downloading/starting 阶段，自行轮询到 running。
          await tunnel.start({ mode: payload.mode, wait: false });
          return ok(await status(true, sensitive, lanLocal));
        }
        case LINK_ENDPOINTS.tunnelStop: {
          // 关闭请求可能正从公网隧道进来：先回 stopping，延迟断开子进程，
          // 否则 cloudflared 被杀时响应也一起丢失，页面会误报“关闭失败”。
          const stopped = await tunnel.stop({ wait: false, delayMs: 900 });
          return ok({ ...(await status(true, sensitive, lanLocal)), tunnel: stopped });
        }
        case LINK_ENDPOINTS.tunnelSetConfig:
          settings.setTunnelConfig(payload);
          return ok(await status(true, sensitive, lanLocal));
        case LINK_ENDPOINTS.lanSetEnabled: return ok({ lanEnabled: settings.setLanEnabled(payload.on !== false), ...(await status(true, sensitive, lanLocal)) });
        case LINK_ENDPOINTS.lanAuthSetEnabled: {
          if (payload.on === false && tunnel.status().phase === 'running') {
            return fail('请先关闭公网隧道，再关闭局域网密码验证');
          }
          return ok({ lanAuthEnabled: settings.setLanAuthEnabled(payload.on !== false), ...(await status(true, sensitive, lanLocal)) });
        }
        case LINK_ENDPOINTS.reset: {
          if (payload.confirm !== true) return fail('重置需要确认');
          // 请求可能正从公网隧道进来：延迟断连，先保证 RPC 响应能送达。
          await tunnel.stop({ wait: false, delayMs: 900 });
          return ok({ ...settings.reset(), ...(await status(true, sensitive, lanLocal)) });
        }
        default: return fail(`Unknown endpoint: ${endpoint}`);
      }
    } catch (err) {
      log(`dsh-link: rpc ${endpoint} failed ${err?.message || err}`);
      return fail(err?.message || String(err));
    }
  }

  async function start() {
    startedAt = Date.now();
    publicIsolating = false;
    disposed = false;
    if (cooldownTimer) { clearTimeout(cooldownTimer); cooldownTimer = null; }
    const priorLock = settings.getSecurityLock();
    if (rotateOnStart) {
      settings.rotateAllPins();
      log(priorLock
        ? `dsh-link: 上次因安全威胁自动停服（${priorLock.reason}），本次启动已重置全部密码`
        : 'dsh-link: 系统已在启动时自动重置局域网与公网密码');
    }
    if (priorLock) settings.clearSecurityLock();
    if (desktop) await resolveDesktopWeb();
    const userOnAttack = rateLimit.onAttack;
    proxy = createGatewayProxy({
      port: listenPort,
      host,
      upstream: { host: '127.0.0.1', port: activeDshPort() },
      resolveUpstream: desktop ? () => ({ host: '127.0.0.1', port: activeDshPort() }) : null,
      // 返回 Promise，代理层在 401 重试前等待重发现完成，确保用新端口/新密钥重签。
      onUpstreamError: desktop ? () => resolveDesktopWeb() : async () => false,
      isPublicHostAllowed: publicHostAllowed,
      settings,
      sessionKey,
      launchToken,
      upstreamCookie: desktop
        ? (authority) => signDesktopCookie(desktopWeb?.secret, authority)
        : () => '',
      log,
      injection,
      mobileDir,
      routes: proxyRoutes,
      rateLimit: {
        ...rateLimit,
        onAttack: (info) => {
          if (typeof userOnAttack === 'function') userOnAttack(info);
          if (!securityAutoStop) return;
          // 给当前请求留出响应时间，避免把登录响应一起掐断。
          setTimeout(() => handleAttack(info), 400).unref?.();
        },
      },
    });
    watchDesktopWeb();
    const info = await proxy.listen();
    log(`dsh-link: gateway ready on :${info.port} -> dsh ${desktop ? 'desktop' : 'web'} :${activeDshPort()}`);
    void tunnel.restore().catch((err) => log(`dsh-link: tunnel restore failed ${err?.message || err}`));
    return { port: info.port };
  }

  async function dispose() {
    if (disposed) return;
    disposed = true;
    if (cooldownTimer) { clearTimeout(cooldownTimer); cooldownTimer = null; }
    if (desktopTimer) { clearInterval(desktopTimer); desktopTimer = null; }
    if (desktopRetryTimer) { clearTimeout(desktopRetryTimer); desktopRetryTimer = null; }
    try {
      if (proxy) {
        // 强制释放残留的 WebSocket/keep-alive 连接，避免关闭时长时间等待。
        proxy.server.closeAllConnections?.();
        await proxy.close();
      }
    } finally {
      proxy = null;
      try { await tunnel.dispose(); } catch (err) { log(`dsh-link: 隧道清理失败 ${err?.message || err}`); }
    }
  }

  return {
    start, dispose, status, rpcHandler, tunnel, settings, sessionKey,
    refreshDesktop: () => resolveDesktopWeb(),
    get proxyRunning() { return !!proxy; },
  };
}

function adminHtml(s, sensitive = true, lanLocal = true) {
  const I = (d) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">${d}</svg>`;
  const ico = {
    copy: I('<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/>'),
    refresh: I('<path d="M20 11a8 8 0 0 0-14.9-4M4 13a8 8 0 0 0 14.9 4"/><path d="M4 4v5h5M20 20v-5h-5"/>'),
    power: I('<path d="M12 3v9"/><path d="M6.3 6.3a8 8 0 1 0 11.4 0"/>'),
    lock: I('<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>'),
    globe: I('<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18"/>'),
    reset: I('<path d="M3 12a9 9 0 1 0 3-6.7"/><path d="M3 4v5h5"/>'),
  };
  const qr = (src, alt) => src
    ? `<div class="qr"><img src="${src}" alt="${alt}"></div>`
    : '<div class="qr empty">二维码不可用</div>';
  const pill = (on, label) => `<span class="pill ${on ? 'on' : 'off'}"><i></i>${label}</span>`;
  const post = (name, body) => `act(${js(name)}, ${js(body)})`;
  const ask = (msg, name, body) => `ask(${js(msg)}, ${js(name)}, ${js(body)})`;
  const addresses = !lanLocal
    ? '<span class="muted">局域网地址仅在本机控制台可见</span>'
    : s.lanAddresses.length ? s.lanAddresses.map((x) => `<code>${esc(typeof x === 'string' ? x : x.address)}</code>`).join(' ') : '<span class="muted">未检测到局域网地址</span>';
  const tunnelPhase = String(s.tunnel?.phase || 'stopped');
  const phaseText = {
    idle: '未连接', stopped: '未连接', downloading: '正在下载公网组件…',
    starting: '正在连接 Cloudflare…', running: '已连接',
    stopping: '正在关闭…', failed: '开启失败',
  };
  const tunnelBusy = ['downloading', 'starting', 'stopping'].includes(tunnelPhase);
  return `<!doctype html><html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="theme-color" content="#5b7cfa"><title>DSH Link 控制台</title><style>
  :root{--brand:#5b7cfa;--ink:#111827;--muted:#6b7280;--line:#e6eaf2;--bg:#f5f7fc}
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;padding:30px 22px 48px;background:radial-gradient(900px 520px at 8% -10%,#e0e7ff 0%,transparent 60%),radial-gradient(700px 460px at 105% 105%,#dbeafe 0%,transparent 55%),var(--bg);
    font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC",sans-serif;color:var(--ink);-webkit-text-size-adjust:100%}
  .wrap{max-width:1020px;margin:0 auto}
  .top{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;margin-bottom:24px;flex-wrap:wrap}
  .brandrow{display:flex;align-items:center;gap:13px}
  .mark{width:44px;height:44px;border-radius:14px;background:linear-gradient(145deg,#5b7cfa,#3f5fe0);color:#fff;display:flex;align-items:center;justify-content:center;box-shadow:0 10px 22px rgba(79,110,247,.26)}
  .mark svg{width:23px;height:23px}
  h1{font-size:22px;margin:0;letter-spacing:-.02em}.eyebrow{font-size:10px;letter-spacing:.18em;font-weight:700;color:var(--brand);text-transform:uppercase;margin-bottom:2px}
  .sub{margin:5px 0 0;font-size:12px;color:var(--muted)}
  .pills{display:flex;gap:7px;flex-wrap:wrap}
  .pill{display:inline-flex;align-items:center;gap:6px;padding:6px 11px;border-radius:999px;font-size:11px;font-weight:650;border:1px solid transparent}
  .pill i{width:6px;height:6px;border-radius:50%}
  .pill.on{background:#ecfdf3;border-color:#abefc6;color:#067647}.pill.on i{background:#12b76a}
  .pill.off{background:#f9fafb;border-color:#e5e7eb;color:#667085}.pill.off i{background:#98a2b3}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:16px}
  .card{background:rgba(255,255,255,.95);border:1px solid rgba(148,163,184,.26);border-radius:20px;padding:22px;box-shadow:0 14px 36px rgba(30,41,90,.06)}
  .card h2{font-size:15px;margin:0 0 14px;display:flex;align-items:center;gap:9px}
  .card h2 span{width:28px;height:28px;border-radius:9px;background:#eef2ff;color:var(--brand);display:flex;align-items:center;justify-content:center;font-size:14px}
  .muted{color:var(--muted);font-size:12px;line-height:1.7;margin:0}
  code{display:inline-block;background:#f2f5fb;border:1px solid #e6eaf2;border-radius:6px;padding:2px 7px;font-size:11px;color:#344054;margin:2px 4px 2px 0}
  .pinrow{display:flex;flex-direction:column;align-items:flex-start;gap:10px;margin:14px 0}.pinrow .copy{flex:0 0 auto;white-space:nowrap}
  .pin{font:700 23px/1.2 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:4px;color:var(--brand);word-break:break-all}
  .qr{margin:14px 0;width:100%;aspect-ratio:1;max-height:210px;border:1px solid var(--line);border-radius:14px;background:#fff;display:flex;align-items:center;justify-content:center;overflow:hidden}
  .qr img{width:100%;height:100%;object-fit:contain}.qr.empty{color:#98a2b3;font-size:12px;background:#fafbfc}
  .url{display:block;font-size:11px;color:#475569;background:#f7f9fd;border:1px solid var(--line);border-radius:9px;padding:9px 11px;word-break:break-all;margin:10px 0;line-height:1.6}
  .urlrow{display:flex;align-items:stretch;gap:8px;margin:10px 0}.urlrow .url{flex:1;margin:0;display:flex;align-items:center}.urlrow .copy{flex:0 0 auto}
  .actions{display:grid;grid-template-columns:1fr 1fr;gap:9px;margin-top:16px}
  .actions.one{grid-template-columns:1fr}
  button,.btn{display:inline-flex;align-items:center;justify-content:center;gap:7px;min-height:40px;padding:9px 14px;border:1px solid transparent;border-radius:11px;background:var(--brand);color:#fff;font:600 12px/1.2 inherit;cursor:pointer;box-shadow:0 5px 14px rgba(79,110,247,.18);text-decoration:none;transition:transform .12s,filter .12s,background .12s}
  button:active,.btn:active{transform:translateY(1px)}
  button:hover,.btn:hover{filter:brightness(1.04)}
  button:disabled{opacity:.5;cursor:not-allowed}
  button.ghost,.btn.ghost{background:#f2f5fb;color:#344054;border-color:#e6eaf2;box-shadow:none}
  button.danger,.btn.danger{background:#fef3f2;color:#b42318;border-color:#fecdca;box-shadow:none}
  button svg{width:15px;height:15px;flex:0 0 auto}
  .copy{min-height:34px;padding:7px 11px;border-radius:9px;font-size:11px}
  input{padding:10px 12px;border:1px solid #d5dae5;border-radius:10px;font-size:13px;outline:none;min-width:0;flex:1;background:#fff;color:var(--ink)}
  input:focus{border-color:var(--brand);box-shadow:0 0 0 3px rgba(91,124,250,.12)}
  .field{display:flex;gap:8px;margin-top:12px}
  .field button{flex:0 0 auto}
  .note{background:#f7f9fd;border:1px solid var(--line);border-left:3px solid var(--brand);border-radius:10px;padding:12px 14px;font-size:12px;color:#475569;line-height:1.75;margin:0 0 12px}
  .steps{margin:0;padding-left:18px;font-size:12px;color:#475569;line-height:1.9}
  .toast{position:fixed;left:50%;bottom:26px;transform:translate(-50%,14px);background:rgba(17,24,39,.94);color:#fff;padding:11px 18px;border-radius:11px;font-size:12px;line-height:1.5;box-shadow:0 12px 30px rgba(17,24,39,.25);opacity:0;pointer-events:none;transition:.22s;z-index:99;max-width:82vw;text-align:center}
  .toast.show{opacity:1;transform:translate(-50%,0)}
  .toast.err{background:rgba(180,35,24,.95)}
  .spinner{width:13px;height:13px;border:2px solid rgba(255,255,255,.45);border-top-color:#fff;border-radius:50%;display:inline-block;animation:spin .7s linear infinite;flex:0 0 auto}
  button.ghost .spinner{border-color:rgba(52,64,84,.28);border-top-color:#344054}
  .phase-busy{color:#b54708!important}
  @keyframes spin{to{transform:rotate(360deg)}}
  @media(max-width:640px){body{padding:20px 14px 40px}.card{padding:18px}h1{font-size:19px}.actions{grid-template-columns:1fr}.actions.two{grid-template-columns:1fr 1fr}}
  </style></head><body><div class="wrap">
  <div class="top"><div class="brandrow"><div class="mark"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.1.1l2-2a5 5 0 0 0-7.1-7.1l-1.1 1.1"/><path d="M14 11a5 5 0 0 0-7.1-.1l-2 2A5 5 0 0 0 12 20l1.1-1.1"/></svg></div>
  <div><div class="eyebrow">DSH Link</div><h1>远程连接控制台</h1><p class="sub">网关 :${esc(s.proxyPort)} → DSH Web :${esc(s.dshPort)}</p></div></div>
  <div class="pills">${pill(s.proxyRunning, '网关运行中')}${pill(s.dshWebReachable, '桌面 DSH 在线')}${pill(s.lanEnabled, '局域网已开启')}${pill(tunnelPhase === 'running', '公网已连接')}${pill(s.security?.autoStopEnabled !== false, '自动防护')}</div></div>
  <div class="grid">
  <div class="card"><h2><span>⌁</span>局域网连接</h2><p class="muted">手机与电脑连同一个 WiFi 时使用。</p>
  ${s.lanEnabled ? `
  <div>${addresses}</div>
  ${!lanLocal
    ? '<p class="muted" style="margin-top:12px">局域网密码与二维码仅在本机控制台可见。请坐到电脑前打开 127.0.0.1 控制台查看，网络端无法读取。</p>'
    : sensitive ? `
  <div class="pinrow"><div class="pin">${esc(s.lanPin)}</div><button class="ghost copy" onclick='copyText(${js(s.lanPin)}, "局域网密码")'>${ico.copy}复制密码</button></div>
  ${qr(s.lanQr, '局域网二维码')}
  <div class="urlrow"><a class="url" href="${esc(s.lanUrl || '#')}">${esc(s.lanUrl || '尚未生成地址')}</a><button class="ghost copy" onclick='copyText(${js(s.lanUrl || '')}, "连接地址")'>${ico.copy}复制地址</button></div>`
    : '<p class="muted" style="margin-top:12px">局域网密码验证已关闭，地址与二维码已隐藏。请先在电脑本机开启密码验证。</p>'}
  <div class="actions two"><button class="ghost" onclick='${post('lan.setEnabled', { on: false })}'>${ico.power}关闭局域网</button>
  ${s.lanAuthEnabled
    ? `<button class="ghost" ${tunnelPhase === 'running' ? 'disabled title="请先关闭公网隧道"' : ''} onclick='${post('lanAuthSetEnabled', { on: false })}'>${ico.lock}关闭密码验证</button>`
    : `<button class="ghost" onclick='${post('lanAuthSetEnabled', { on: true })}'>${ico.lock}开启密码验证</button>`}</div>`
  : `<p class="muted" style="margin-top:12px">局域网未开启，开启后才会显示地址、二维码和密码。</p><div class="actions one"><button onclick='${post('lan.setEnabled', { on: true })}'>${ico.power}开启局域网</button></div>`}</div>
  <div class="card"><h2><span>◎</span>公网连接</h2><p class="muted">通过 Cloudflare 隧道访问，离开家也能用。公网密码独立于局域网。</p>
  ${tunnelPhase === 'running' && s.publicUrl && sensitive ? `
  <div class="pinrow"><div class="pin">${esc(s.publicPin)}</div><button class="ghost copy" onclick='copyText(${js(s.publicPin)}, "公网密码")'>${ico.copy}复制密码</button></div>
  ${qr(s.publicQr, '公网二维码')}
  <div class="urlrow"><span class="url">${esc(s.publicUrl)}</span><button class="ghost copy" onclick='copyText(${js(s.publicUrl)}, "连接地址")'>${ico.copy}复制地址</button></div>
  <p class="muted" style="margin-top:-2px">二维码只含连接地址，不含密码；在手机端输入上方密码完成验证。</p>`
  : tunnelPhase === 'running' && !sensitive
    ? '<p class="muted" style="margin-top:12px">公网密码与地址已隐藏。请先开启局域网密码验证，再回到本机控制台查看。</p>'
  : `<p class="muted" style="margin-top:12px">公网未开启，开启后才会显示地址、二维码和密码。</p>`}
  <div class="actions two">
  <button id="btnTunnelStart" class="${tunnelPhase === 'running' ? 'ghost' : ''}" ${tunnelBusy || tunnelPhase === 'running' ? 'disabled' : ''} onclick='startTunnel()'>${ico.globe}${tunnelPhase === 'downloading' ? '<span class="spinner"></span>下载组件中…' : tunnelPhase === 'starting' ? '<span class="spinner"></span>正在连接…' : '开启公网'}</button>
  <button id="btnTunnelStop" class="ghost" ${tunnelBusy || tunnelPhase !== 'running' ? 'disabled' : ''} onclick='stopTunnel()'>${ico.power}${tunnelPhase === 'stopping' ? '<span class="spinner"></span>正在关闭…' : '关闭公网'}</button></div>
  <p class="muted ${tunnelBusy ? 'phase-busy' : ''}" id="tunnelPhaseText" style="margin-top:12px">隧道状态：${esc(phaseText[tunnelPhase] || tunnelPhase)}${s.tunnel.error ? ' · ' + esc(s.tunnel.error) : ''}</p></div>
  <div class="card"><h2><span>⚙</span>设置与诊断</h2>
  ${sensitive ? `<p class="muted">隧道模式：${esc(s.tunnelConfig.mode)}${s.tunnelConfig.hostname ? ' · ' + esc(s.tunnelConfig.hostname) : ''} · 局域网密码验证：${s.lanAuthEnabled ? '开启' : '关闭'}</p>` : '<p class="muted">隧道配置已隐藏（局域网密码验证关闭）。</p>'}
  <p class="note" style="margin-top:12px">访问密码由系统每次启动时自动生成（20 位字母、数字与符号），不再提供手动设置。局域网密码属于本机机密，仅本机控制台可见，网络端（含已登录的手机）不会返回。检测到连续爆破时：公网入口自动隔离、轮换密码并在冷却后恢复；局域网来源按 IP 封禁。本机控制台始终保持可用。</p>
  ${s.security?.lastLock ? `<p class="muted" style="margin-top:10px;color:#b42318">上次安全停服：${esc(s.security.lastLock.reason)} · ${new Date(s.security.lastLock.at).toLocaleString('zh-CN')}</p>` : ''}
  <div class="actions two"><button class="ghost" onclick='location.reload()'>${ico.refresh}刷新状态</button>
  <button class="danger" onclick='${ask('这会清空设置并轮换密码，确定继续？', 'link.reset', { confirm: true })}'>${ico.reset}恢复默认</button></div></div>
  <div class="card"><h2><span>↻</span>数据是怎么同步的</h2>
  <p class="note">${s.dshMode === 'desktop'
    ? '手机端直连电脑桌面 DSH 进程自身的 Web 服务：会话与桌面界面在同一进程内，请求与 WebSocket 实时转发，正在进行的对话也会实时跟随。'
    : '手机端不是会话副本，而是直接打开电脑上的 DSH Web：请求与 WebSocket 都实时转发，所以会话列表、消息、流式输出和工具审批与桌面是同一份数据。'}</p>
  <ol class="steps"><li>电脑需保持开机，并运行桌面 DSH${s.dshPort ? `（当前 Web 端口 127.0.0.1:${s.dshPort}）` : '（尚未发现，网关会自动重试）'}。</li><li>电脑关机或 DSH 退出时，手机无法访问会话，不会保留离线副本。</li><li>桌面本地界面状态（展开的面板、草稿等由浏览器本地保存的部分）不会跨设备同步。</li></ol>
  <div class="actions"><a class="url" style="margin:0" href="/app/">打开手机首页</a></div></div>
  </div></div>
  <script>
  var toastEl=document.createElement('div');toastEl.className='toast';document.body.appendChild(toastEl);var toastTimer;
  function toast(msg,isErr){toastEl.textContent=msg;toastEl.className='toast show'+(isErr?' err':'');clearTimeout(toastTimer);toastTimer=setTimeout(function(){toastEl.className='toast'},2200)}
  var phaseMap=${js(phaseText)};
  var tunnelState=${js(tunnelPhase)};
  var tunnelBusy=${js(tunnelBusy)};
  var ICON_START=${js(ico.globe)};
  var ICON_STOP=${js(ico.power)};
  var pollTimer=null;
  function isBusyPhase(p){return p==='downloading'||p==='starting'||p==='stopping'}
  function renderTunnel(phase,error){
    tunnelState=phase||'idle';
    var spin='<span class="spinner"></span>';
    var start=document.getElementById('btnTunnelStart');
    var stop=document.getElementById('btnTunnelStop');
    var text=document.getElementById('tunnelPhaseText');
    if(text){
      text.textContent='隧道状态：'+(phaseMap[tunnelState]||tunnelState)+(error?' · '+error:'');
      text.className='muted'+(isBusyPhase(tunnelState)?' phase-busy':'');
    }
    if(!start||!stop)return;
    start.innerHTML=ICON_START+(tunnelState==='downloading'?spin+'下载组件中…':tunnelState==='starting'?spin+'正在连接…':'开启公网');
    stop.innerHTML=ICON_STOP+(tunnelState==='stopping'?spin+'正在关闭…':'关闭公网');
    start.disabled=tunnelBusy||tunnelState==='running';
    stop.disabled=tunnelBusy||tunnelState!=='running';
  }
  async function rpc(endpoint,payload){
    var r=await fetch('/dsh-link/rpc',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({rpcId:String(Date.now()),method:endpoint,payload})});
    var j=await r.json();return j.result||j;
  }
  async function act(endpoint,payload){
    try{
      var result=await rpc(endpoint,payload);
      if(result&&result.ok){toast('已更新');setTimeout(function(){location.reload()},650)}
      else{toast((result&&result.error&&result.error.message)||'操作失败',true)}
    }catch(e){toast('操作失败：'+e.message,true)}
  }
  function ask(msg,endpoint,payload){if(confirm(msg))return act(endpoint,payload)}
  function watchTunnel(){
    if(pollTimer)clearInterval(pollTimer);
    var ticks=0;
    pollTimer=setInterval(async function(){
      try{
        var res=await fetch('/dsh-link/status',{cache:'no-store'});
        var s=await res.json();var t=s.tunnel||{};
        renderTunnel(t.phase||'idle',t.error);
        if(t.phase==='running'){
          clearInterval(pollTimer);pollTimer=null;tunnelBusy=false;
          toast('公网已开启');setTimeout(function(){location.reload()},450);return;
        }
        if(t.phase==='failed'){
          clearInterval(pollTimer);pollTimer=null;tunnelBusy=false;
          toast('公网开启失败'+(t.error?'：'+t.error:''),true);return;
        }
        if(t.phase==='idle'&&tunnelState==='stopping'){
          clearInterval(pollTimer);pollTimer=null;tunnelBusy=false;
          toast('公网已关闭');setTimeout(function(){location.reload()},300);return;
        }
        if(++ticks>180){
          clearInterval(pollTimer);pollTimer=null;tunnelBusy=false;
          toast('操作超时，请刷新查看状态',true);
        }
      }catch(e){/* 轮询期间网络抖动不打断 */}
    },1000);
  }
  async function startTunnel(){
    if(tunnelBusy)return;
    if(!confirm('公网入口等于把能执行代码的 DSH 暴露到互联网，请确认继续。'))return;
    tunnelBusy=true;renderTunnel('downloading');
    try{
      var result=await rpc('tunnel.start',{disclaimer:true});
      if(!result||!result.ok)throw new Error((result&&result.error&&result.error.message)||'开启失败');
      var t=result.value&&result.value.tunnel;
      if(t)renderTunnel(t.phase||'starting',t.error);
      watchTunnel();
    }catch(e){tunnelBusy=false;renderTunnel(tunnelState);toast('开启失败：'+e.message,true)}
  }
  async function stopTunnel(){
    if(tunnelBusy)return;
    tunnelBusy=true;renderTunnel('stopping');
    try{
      var result=await rpc('tunnel.stop',{});
      if(!result||!result.ok)throw new Error((result&&result.error&&result.error.message)||'关闭失败');
      tunnelBusy=false;
      // 服务端会延迟断开隧道以保证这条响应能送达；此时页面可能已经运行在隧道里，
      // 不要 reload 或等待轮询。按钮立即恢复，避免停在“正在关闭…”的 loading 态。
      renderTunnel('idle');
      toast('公网已关闭');
    }catch(e){tunnelBusy=false;renderTunnel(tunnelState);toast('关闭失败：'+e.message,true)}
  }
  function copyText(text,label){
    if(!text){toast('暂无可复制的内容',true);return}
    function done(){toast('已复制'+(label?'：'+label:''))}
    if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(text).then(done,function(){fallback()})}else{fallback()}
    function fallback(){var i=document.createElement('textarea');i.value=text;document.body.appendChild(i);i.select();try{document.execCommand('copy');done()}catch(e){toast('复制失败，请长按选择',true)}document.body.removeChild(i)}
  }
  renderTunnel(tunnelState,${js(s.tunnel.error || '')});
  if(tunnelBusy)watchTunnel();
  window.act=act;
  </script></body></html>`;
}
