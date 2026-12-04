// 网关服务编排：代理 + 隧道 + 状态/控制接口 + 二维码。

import { createConnection } from 'node:net';
import { createSettings, dshHome, lanAddresses, randomSessionKey, classifyHost, policyHost, checkAccess, loginPageHtml } from './core.js';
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
  refreshLanPin: 'pin.lanRefresh',
  setPin: 'pin.set',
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
} = {}) {
  const settings = givenSettings || createSettings(home);
  const listenPort = port || settings.proxyPort;

  // 桌面直连：手机 -> 网关 -> 桌面 Desktop 进程自身的 Web 服务。
  // 端口随桌面进程启动而变，这里维护一个可自动重发现的上游解析器。
  let desktopWeb = null;       // { port, authority, secret }
  let desktopTimer = null;
  let desktopReady = false;
  const fallbackPort = dshPort;

  function activeDshPort() { return desktopWeb?.port || fallbackPort; }

  async function resolveDesktopWeb() {
    if (!desktop) return false;
    if (desktopResolver) {
      const injected = await desktopResolver();
      if (!injected) { desktopReady = false; return false; }
      desktopWeb = { port: injected.port, authority: injected.authority || `127.0.0.1:${injected.port}`, secret: injected.secret };
      desktopReady = true;
      return true;
    }
    const secret = desktopWeb?.secret || await readBrowserSecret(home).catch(() => null);
    if (!secret) { log('dsh-link: 桌面直连缺少浏览器会话密钥'); return false; }
    // 现有端口仍有效时直接复用，避免每次请求都扫端口。
    if (desktopWeb?.port && await verifyDesktopWeb(desktopWeb.port, secret)) {
      desktopReady = true;
      return true;
    }
    const found = await discoverDesktopWeb({ home, secret, excludePorts: [listenPort], log });
    if (found && found.verified && found.secret) {
      desktopWeb = { port: found.port, authority: found.authority, secret: found.secret };
      desktopReady = true;
      log(`dsh-link: 桌面直连已就绪 :${found.port}（与桌面界面同进程，实时同步）`);
      return true;
    }
    desktopReady = false;
    return false;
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
      let pin = settings.getPublicPin();
      if (mode === 'quick') pin = settings.rotatePublicPin();
      log(`dsh-link: public access ready (${mode}) ${url || ''} pin=${pin}`);
    },
  });

  let proxy = null;
  let startedAt = null;

  // 管理路由必须复用 proxy 层算好的策略 Host。Host 头可伪造，直接用 req.headers.host
  // 会让局域网/公网访问者伪装成 loopback 绕过密码校验。
  function routeContext(req, ctx) {
    const host = ctx?.host || policyHost(req, String(req.headers.host ?? ''));
    return { host, kind: classifyHost(host) };
  }

  const proxyRoutes = {
    '/dsh-link/health': (req, res) => {
      // 探测结果不含敏感信息；PWA 首页可能管理另一台不同源的电脑，需允许跨源读取。
      res.writeHead(200, {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
        'access-control-allow-origin': '*',
      });
      res.end(JSON.stringify({ ok: true, service: 'dsh-link', uptime: startedAt ? Date.now() - startedAt : 0 }));
    },
    '/dsh-link/upstream': (req, res) => {
      void (async () => {
        const port = activeDshPort();
        const reachable = await probeUpstream(port);
        res.writeHead(200, {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': 'no-store',
          'access-control-allow-origin': '*',
        });
        res.end(JSON.stringify({ ok: reachable, dshPort: port, mode: desktop ? 'desktop' : 'web' }));
      })();
    },
    '/dsh-link/status': (req, res, ctx) => {
      void (async () => {
        try {
          const { host, kind } = routeContext(req, ctx);
          const access = checkAccess(req, { host, sessionKey, settings });
          if (kind !== 'loopback' && !access.ok) {
            res.writeHead(401, { 'content-type': 'application/json; charset=utf-8' });
            res.end('{"error":"unauthorized"}');
            return;
          }
          res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
          res.end(JSON.stringify(await status()));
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
          const access = checkAccess(req, { host, sessionKey, settings });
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
          const result = await rpcHandler(parsed.method, parsed.payload || {});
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
        const access = checkAccess(req, { host, sessionKey, settings });
        // 控制台会显示密码和开关，非本机访问必须先通过密码验证。
        if (kind !== 'loopback' && !access.ok) {
          res.writeHead(401, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
          res.end(loginPageHtml({ isPublic: kind === 'public', next: '/dsh-link/admin' }));
          return;
        }
        const s = await status(true);
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
        res.end(adminHtml(s));
      })();
    },
  };

  // 连接地址与二维码只放入口地址，绝不携带密码；密码必须单独输入。
  function makeUrl(address) {
    return new URL(`http://${address}:${listenPort}/`).toString();
  }

  async function status(includeQr = true) {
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
    };
    if (includeQr) {
      s.lanQr = lanUrl ? await qrDataUrl(lanUrl) : null;
      s.publicQr = publicUrl ? await qrDataUrl(publicUrl) : null;
    }
    return s;
  }

  async function rpcHandler(endpoint, payload = {}) {
    try {
      switch (endpoint) {
        case LINK_ENDPOINTS.status: return ok(await status());
        case LINK_ENDPOINTS.tunnelStart: {
          if (payload.disclaimer !== true) return fail('开启公网前请先勾选安全免责声明');
          // 非阻塞启动：控制台立即拿到 downloading/starting 阶段，自行轮询到 running。
          await tunnel.start({ mode: payload.mode, wait: false });
          return ok(await status());
        }
        case LINK_ENDPOINTS.tunnelStop: {
          // 关闭请求可能正从公网隧道进来：先回 stopping，延迟断开子进程，
          // 否则 cloudflared 被杀时响应也一起丢失，页面会误报“关闭失败”。
          const stopped = await tunnel.stop({ wait: false, delayMs: 900 });
          return ok({ ...(await status()), tunnel: stopped });
        }
        case LINK_ENDPOINTS.tunnelSetConfig:
          settings.setTunnelConfig(payload);
          return ok(await status());
        case LINK_ENDPOINTS.refreshLanPin:
          return ok({ lanPin: settings.refreshLanPin(), ...(await status()) });
        case LINK_ENDPOINTS.setPin: {
          if (payload.which !== 'public' && payload.which !== 'lan') return fail('未知密码类型');
          return ok({ pin: settings.setPin(payload.which, payload.value), ...(await status()) });
        }
        case LINK_ENDPOINTS.lanSetEnabled: return ok({ lanEnabled: settings.setLanEnabled(payload.on !== false), ...(await status()) });
        case LINK_ENDPOINTS.lanAuthSetEnabled: return ok({ lanAuthEnabled: settings.setLanAuthEnabled(payload.on !== false), ...(await status()) });
        case LINK_ENDPOINTS.reset: {
          if (payload.confirm !== true) return fail('重置需要确认');
          tunnel.stop();
          return ok({ ...settings.reset(), ...(await status()) });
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
    if (desktop) await resolveDesktopWeb();
    proxy = createGatewayProxy({
      port: listenPort,
      host,
      upstream: { host: '127.0.0.1', port: activeDshPort() },
      resolveUpstream: desktop ? () => ({ host: '127.0.0.1', port: activeDshPort() }) : null,
      onUpstreamError: desktop ? () => { void resolveDesktopWeb().catch(() => {}); } : () => {},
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
    });
    watchDesktopWeb();
    const info = await proxy.listen();
    log(`dsh-link: gateway ready on :${info.port} -> dsh ${desktop ? 'desktop' : 'web'} :${activeDshPort()}`);
    void tunnel.restore().catch((err) => log(`dsh-link: tunnel restore failed ${err?.message || err}`));
    return { port: info.port };
  }

  async function dispose() {
    await tunnel.dispose();
    if (desktopTimer) { clearInterval(desktopTimer); desktopTimer = null; }
    if (proxy) {
      // 强制释放残留的 WebSocket/keep-alive 连接，避免关闭时长时间等待。
      proxy.server.closeAllConnections?.();
      await proxy.close();
    }
    proxy = null;
  }

  return {
    start, dispose, status, rpcHandler, tunnel, settings, sessionKey,
    refreshDesktop: () => resolveDesktopWeb(),
    get proxyRunning() { return !!proxy; },
  };
}

function adminHtml(s) {
  const I = (d) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">${d}</svg>`;
  const ico = {
    copy: I('<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/>'),
    refresh: I('<path d="M20 11a8 8 0 0 0-14.9-4M4 13a8 8 0 0 0 14.9 4"/><path d="M4 4v5h5M20 20v-5h-5"/>'),
    power: I('<path d="M12 3v9"/><path d="M6.3 6.3a8 8 0 1 0 11.4 0"/>'),
    lock: I('<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>'),
    globe: I('<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18"/>'),
    save: I('<path d="M5 4h12l3 3v13H4V4z"/><path d="M8 4v6h8V4M8 20v-6h8v6"/>'),
    reset: I('<path d="M3 12a9 9 0 1 0 3-6.7"/><path d="M3 4v5h5"/>'),
  };
  const qr = (src, alt) => src
    ? `<div class="qr"><img src="${src}" alt="${alt}"></div>`
    : '<div class="qr empty">二维码不可用</div>';
  const pill = (on, label) => `<span class="pill ${on ? 'on' : 'off'}"><i></i>${label}</span>`;
  const post = (name, body) => `act(${JSON.stringify(name)}, ${JSON.stringify(body)})`;
  const ask = (msg, name, body) => `ask(${JSON.stringify(msg)}, ${JSON.stringify(name)}, ${JSON.stringify(body)})`;
  const addresses = s.lanAddresses.length ? s.lanAddresses.map((x) => `<code>${esc(typeof x === 'string' ? x : x.address)}</code>`).join(' ') : '<span class="muted">未检测到局域网地址</span>';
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
  .pinrow{display:flex;align-items:center;gap:8px;margin:14px 0}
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
  <div class="pills">${pill(s.proxyRunning, '网关运行中')}${pill(s.dshWebReachable, '桌面 DSH 在线')}${pill(s.lanEnabled, '局域网已开启')}${pill(tunnelPhase === 'running', '公网已连接')}</div></div>
  <div class="grid">
  <div class="card"><h2><span>⌁</span>局域网连接</h2><p class="muted">手机与电脑连同一个 WiFi 时使用。</p>
  ${s.lanEnabled ? `
  <div>${addresses}</div>
  <div class="pinrow"><div class="pin">${esc(s.lanPin)}</div><button class="ghost copy" onclick='copyText(${JSON.stringify(s.lanPin)}, "局域网密码")'>${ico.copy}复制密码</button></div>
  ${qr(s.lanQr, '局域网二维码')}
  <div class="urlrow"><a class="url" href="${esc(s.lanUrl || '#')}">${esc(s.lanUrl || '尚未生成地址')}</a><button class="ghost copy" onclick='copyText(${JSON.stringify(s.lanUrl || '')}, "连接地址")'>${ico.copy}复制地址</button></div>
  <div class="actions two"><button class="ghost" onclick='${post('lan.setEnabled', { on: false })}'>${ico.power}关闭局域网</button>
  <button class="ghost" onclick='${post('pin.lanRefresh', {})}'>${ico.refresh}刷新密码</button>
  <button class="ghost" onclick='${post('lanAuthSetEnabled', { on: !s.lanAuthEnabled })}'>${ico.lock}${s.lanAuthEnabled ? '关闭密码验证' : '开启密码验证'}</button></div>`
  : `<p class="muted" style="margin-top:12px">局域网未开启，开启后才会显示地址、二维码和密码。</p><div class="actions one"><button onclick='${post('lan.setEnabled', { on: true })}'>${ico.power}开启局域网</button></div>`}</div>
  <div class="card"><h2><span>◎</span>公网连接</h2><p class="muted">通过 Cloudflare 隧道访问，离开家也能用。公网密码独立于局域网。</p>
  ${tunnelPhase === 'running' && s.publicUrl ? `
  <div class="pinrow"><div class="pin">${esc(s.publicPin)}</div><button class="ghost copy" onclick='copyText(${JSON.stringify(s.publicPin)}, "公网密码")'>${ico.copy}复制密码</button></div>
  ${qr(s.publicQr, '公网二维码')}
  <div class="urlrow"><span class="url">${esc(s.publicUrl)}</span><button class="ghost copy" onclick='copyText(${JSON.stringify(s.publicUrl)}, "连接地址")'>${ico.copy}复制地址</button></div>
  <p class="muted" style="margin-top:-2px">二维码只含连接地址，不含密码；在手机端输入上方密码完成验证。</p>`
  : `<p class="muted" style="margin-top:12px">公网未开启，开启后才会显示地址、二维码和密码。</p>`}
  <div class="actions two">
  <button id="btnTunnelStart" class="${tunnelPhase === 'running' ? 'ghost' : ''}" ${tunnelBusy || tunnelPhase === 'running' ? 'disabled' : ''} onclick='startTunnel()'>${ico.globe}${tunnelPhase === 'downloading' ? '<span class="spinner"></span>下载组件中…' : tunnelPhase === 'starting' ? '<span class="spinner"></span>正在连接…' : '开启公网'}</button>
  <button id="btnTunnelStop" class="ghost" ${tunnelBusy || tunnelPhase !== 'running' ? 'disabled' : ''} onclick='stopTunnel()'>${ico.power}${tunnelPhase === 'stopping' ? '<span class="spinner"></span>正在关闭…' : '关闭公网'}</button></div>
  <p class="muted ${tunnelBusy ? 'phase-busy' : ''}" id="tunnelPhaseText" style="margin-top:12px">隧道状态：${esc(phaseText[tunnelPhase] || tunnelPhase)}${s.tunnel.error ? ' · ' + esc(s.tunnel.error) : ''}</p></div>
  <div class="card"><h2><span>⚙</span>设置与诊断</h2>
  <p class="muted">隧道模式：${esc(s.tunnelConfig.mode)}${s.tunnelConfig.hostname ? ' · ' + esc(s.tunnelConfig.hostname) : ''} · 局域网密码验证：${s.lanAuthEnabled ? '开启' : '关闭'}</p>
  <div class="field"><input id="customPin" placeholder="自定义密码（8-64 位）" maxlength="64"><button onclick='setPin()'>${ico.save}设置公网密码</button></div>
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
  var phaseMap=${JSON.stringify(phaseText)};
  var tunnelState=${JSON.stringify(tunnelPhase)};
  var tunnelBusy=${JSON.stringify(tunnelBusy)};
  var ICON_START=${JSON.stringify(ico.globe)};
  var ICON_STOP=${JSON.stringify(ico.power)};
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
  function setPin(){var v=document.getElementById('customPin').value.trim();if(v.length<8||v.length>64){toast('密码长度需为 8-64 位',true);return}act('pin.set',{which:'public',value:v})}
  renderTunnel(tunnelState,${JSON.stringify(s.tunnel.error || '')});
  if(tunnelBusy)watchTunnel();
  window.act=act;
  </script></body></html>`;
}
