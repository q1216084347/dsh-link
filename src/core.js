// dsh-link 网关基础设施：设置持久化、访问凭据、来源判定、限速、登录页。
// 本文件为本项目独立实现，参考 dsh-pocket 的威胁模型（fail-closed host 判定、
// cookie 绑定进程密钥、登录限速），不复制其源码。

import { createHash, randomInt, randomBytes, timingSafeEqual } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { homedir } from 'node:os';

export const LINK_NAME = 'dsh-link';
export const PIN_RE = /^[A-Za-z0-9]{8,64}$/;
const SESSION_COOKIE = 'dsh_link_session';
const COOKIE_MAX_AGE = 30 * 24 * 60 * 60;

export function dshHome(explicit) {
  return explicit || process.env.DSH_HOME || join(homedir(), '.dsh');
}

export function newPin() {
  return String(randomInt(10_000_000, 100_000_000));
}

function writePrivate(path, value) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, String(value), { mode: 0o600 });
  return String(value);
}

function readPinFile(path) {
  try {
    const value = readFileSync(path, 'utf8').trim();
    return PIN_RE.test(value) ? value : null;
  } catch {
    return null;
  }
}

const HOSTNAME_RE = /^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/;
function normalizeTunnelHostname(value) {
  const v = String(value ?? '').trim().toLowerCase();
  if (!v) return '';
  if (!HOSTNAME_RE.test(v)) throw new Error('隧道域名格式不正确');
  return v;
}

/** 凭据与开关都放在 $DSH_HOME/dsh-link，不碰 DSH 自身数据。 */
export function createSettings(home = dshHome()) {
  const root = join(home, LINK_NAME);
  const pinPath = join(root, 'pin-public');
  const lanPinPath = join(root, 'pin-lan');
  const settingsPath = join(root, 'settings.json');

  function load() {
    try {
      return JSON.parse(readFileSync(settingsPath, 'utf8'));
    } catch {
      return {};
    }
  }
  function save(patch) {
    const next = { ...load(), ...patch };
    mkdirSync(root, { recursive: true });
    writeFileSync(settingsPath, JSON.stringify(next, null, 2), { mode: 0o600 });
    return next;
  }
  const settings = {
    root,
    get pinPath() { return pinPath; },
    get lanPinPath() { return lanPinPath; },
    get settingsPath() { return settingsPath; },
    load,
    save,
    getPublicPin() { return readPinFile(pinPath) || writePrivate(pinPath, newPin()); },
    getLanPin() { return readPinFile(lanPinPath) || writePrivate(lanPinPath, newPin()); },
    setPin(kind, value) {
      const v = String(value ?? '').trim();
      if (!PIN_RE.test(v)) throw new Error('密码必须是 8–64 位英文字母或数字');
      writePrivate(kind === 'public' ? pinPath : lanPinPath, v);
      save({ [`${kind}PinCustom`]: true });
      return v;
    },
    rotatePublicPin() {
      if (load().publicPinCustom) return settings.getPublicPin();
      return writePrivate(pinPath, newPin());
    },
    refreshLanPin() { return writePrivate(lanPinPath, newPin()); },
    get lanEnabled() { return load().lanEnabled !== false; },
    setLanEnabled(on) { return !!save({ lanEnabled: on !== false }).lanEnabled; },
    get lanAuthEnabled() { return load().lanAuthEnabled !== false; },
    setLanAuthEnabled(on) { return !!save({ lanAuthEnabled: on !== false }).lanAuthEnabled; },
    get proxyPort() { return Number(load().proxyPort) || 3082; },
    setProxyPort(port) { return save({ proxyPort: Number(port) }).proxyPort; },
    get tunnelMode() { return load().tunnelMode === 'named' ? 'named' : 'quick'; },
    setTunnelMode(mode) {
      if (mode !== 'quick' && mode !== 'named') throw new Error('隧道模式只能是 quick 或 named');
      return save({ tunnelMode: mode }).tunnelMode;
    },
    get tunnelHostname() { return String(load().tunnelHostname || ''); },
    setTunnelHostname(v) { return save({ tunnelHostname: normalizeTunnelHostname(v) }).tunnelHostname; },
    get tunnelToken() { return String(load().tunnelToken || ''); },
    setTunnelConfig({ mode, hostname, token } = {}) {
      if (mode !== undefined && mode !== 'quick' && mode !== 'named') throw new Error('隧道模式只能是 quick 或 named');
      const patch = {};
      if (mode !== undefined) patch.tunnelMode = mode;
      if (hostname !== undefined) patch.tunnelHostname = normalizeTunnelHostname(hostname);
      if (token !== undefined && String(token)) patch.tunnelToken = String(token);
      save(patch);
      return { mode: settings.tunnelMode, hostname: settings.tunnelHostname, tokenSet: !!settings.tunnelToken };
    },
    get autoTunnel() { return load().autoTunnel === true; },
    setAutoTunnel(on) { return save({ autoTunnel: on === true }).autoTunnel === true; },
    get cloudflaredPath() { return String(load().cloudflaredPath || ''); },
    setCloudflaredPath(v) { return save({ cloudflaredPath: String(v || '') }).cloudflaredPath; },
    reset() {
      for (const p of [pinPath, lanPinPath, settingsPath]) {
        try { writeFileSync(p, ''); } catch { /* ignore */ }
      }
      return { publicPin: settings.getPublicPin(), lanPin: settings.getLanPin() };
    },
  };
  return settings;
}

/** Host 分类：fail closed —— 只有 loopback / 私网算内网，其余域名一律公网。 */
export function classifyHost(rawHost) {
  let name = String(rawHost ?? '').trim().toLowerCase();
  if (name.startsWith('[')) {
    const end = name.indexOf(']');
    name = end >= 0 ? name.slice(1, end) : name;
  } else {
    name = name.replace(/:\d+$/, '');
  }
  if (name === 'localhost' || name === '0.0.0.0' || name === '::1' || /^127\./.test(name)) return 'loopback';
  if (/^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1(?:0\d|1\d|2[0-7]))\.)/.test(name)) return 'lan';
  if (/^(?:fe80:|f[cd][0-9a-f]{2}:)/.test(name) && name.includes(':')) return 'lan';
  if (name === '' || name.includes(':')) return 'loopback';
  if (name.endsWith('.local') || !name.includes('.')) return 'lan';
  return 'public';
}

/** TCP 源地址分类：不可伪造，用来给 Host 头声明设下限（只收紧、不放松）。 */
export function classifySource(addr) {
  let a = String(addr ?? '').trim().toLowerCase();
  if (!a) return null;
  if (a.startsWith('::ffff:')) a = a.slice(7);
  if (a === '::1' || /^127\./.test(a)) return 'loopback';
  if (/^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1(?:0\d|1\d|2[0-7]))\.)/.test(a)) return 'lan';
  if (/^169\.254\./.test(a)) return 'lan';
  if (/^(?:fe80:|f[cd][0-9a-f]{2}:)/.test(a)) return 'lan';
  return 'public';
}

const RANK = { loopback: 0, lan: 1, public: 2 };

/** 策略用 Host：源地址等级高于 Host 声明时，用不可伪造的源地址替代。 */
export function policyHost(req, host) {
  const actual = classifySource(req?.socket?.remoteAddress);
  if (!actual) return host;
  const claimed = classifyHost(host);
  if (RANK[actual] <= RANK[claimed]) return host;
  let addr = String(req.socket.remoteAddress);
  if (addr.toLowerCase().startsWith('::ffff:')) addr = addr.slice(7);
  return addr;
}

export function isLoopbackHost(host) {
  return classifyHost(host) === 'loopback';
}

export function clientIp(req) {
  const addr = String(req.socket?.remoteAddress ?? '');
  if (classifySource(addr) === 'loopback') {
    const cf = String(req.headers?.['cf-connecting-ip'] ?? '').trim();
    if (cf) return cf; // 隧道流量来自 cloudflared 回环，此时 Cloudflare 写的头可信
  }
  return addr || 'unknown';
}

export function parseCookies(header) {
  const out = {};
  for (const part of String(header ?? '').split(';')) {
    const at = part.indexOf('=');
    if (at > 0) out[part.slice(0, at).trim()] = part.slice(at + 1).trim();
  }
  return out;
}

export function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
}

function sessionTokenValue(_pin, sessionKey, kind) {
  // 会话只绑定进程密钥与访问类型，不绑定当前密码：
  // 快速隧道启动时会自动轮换公网密码，若把密码算进 cookie，已打开的控制台会立刻掉登录态。
  // 密码本身仍决定新设备能否登录；已登录会话相当于“记住登录”，与常见 Web 应用一致。
  return createHash('sha256').update(`${sessionKey}:${kind}`).digest('hex');
}

/**
 * 访问判定。返回 { protected, token, ok, kind }。
 * ?token= 与 cookie 都支持；cookie 绑定进程 sessionKey，DSH 重启后自然失效。
 */
export function checkAccess(req, { host, sessionKey, settings }) {
  const kind = classifyHost(host);
  const protectedHost = kind === 'public'
    || (kind === 'lan' && settings.lanAuthEnabled);
  const token = kind === 'public' ? settings.getPublicPin() : settings.getLanPin();
  if (!protectedHost) return { protected: false, token, ok: true, kind };
  const cookies = parseCookies(req.headers?.cookie);
  const expected = sessionTokenValue(token, sessionKey, kind);
  if (safeEqual(cookies[SESSION_COOKIE] ?? '', expected)) {
    return { protected: true, token, ok: true, kind };
  }
  let raw = null;
  try { raw = new URL(req.url ?? '/', 'http://x').searchParams.get('token'); } catch { /* ignore */ }
  if (raw && safeEqual(raw, token)) {
    return { protected: true, token, ok: true, kind, rawToken: raw };
  }
  return { protected: true, token, ok: false, kind };
}

export function sessionCookie(pin, sessionKey, kind) {
  return `${SESSION_COOKIE}=${sessionTokenValue(pin, sessionKey, kind)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${COOKIE_MAX_AGE}`;
}

export function createRateLimiter({ windowMs = 60_000, maxFailures = 5, lockMs = 60_000, globalMax = 50, globalLockMs = 30_000 } = {}) {
  const failures = new Map();
  const locks = new Map();
  let global = { count: 0, start: 0, until: 0 };
  return {
    status(ip) {
      const now = Date.now();
      if (global.until > now) return { locked: true, retryAfter: Math.ceil((global.until - now) / 1000) };
      const until = locks.get(ip) ?? 0;
      if (until > now) return { locked: true, retryAfter: Math.ceil((until - now) / 1000) };
      return { locked: false, retryAfter: 0 };
    },
    record(ip) {
      const now = Date.now();
      let rec = failures.get(ip);
      if (!rec || now - rec.start > windowMs) rec = { count: 0, start: now };
      rec.count += 1;
      failures.set(ip, rec);
      if (now - global.start > windowMs) global = { count: 0, start: now, until: global.until };
      global.count += 1;
      if (rec.count >= maxFailures) locks.set(ip, now + lockMs);
      if (global.count >= globalMax) global.until = now + globalLockMs;
      if (failures.size > 2000) {
        for (const [k, v] of failures) if (now - v.start > windowMs) failures.delete(k);
      }
    },
    clear(ip) { failures.delete(ip); locks.delete(ip); },
  };
}

const PAGE_CSS = `
  *{box-sizing:border-box}
  html,body{height:100%}
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
    background:radial-gradient(1000px 600px at 15% -10%,#e0e7ff 0%,transparent 60%),
    radial-gradient(800px 500px at 110% 110%,#dbeafe 0%,transparent 55%),#f5f7fc;
    font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC",sans-serif;
    color:#111827;padding:24px;-webkit-text-size-adjust:100%}
  .card{width:100%;max-width:390px;background:rgba(255,255,255,.94);border:1px solid rgba(148,163,184,.28);
    border-radius:24px;padding:32px 26px 26px;text-align:center;
    box-shadow:0 24px 60px rgba(30,41,90,.12),0 2px 8px rgba(30,41,90,.04)}
  .mark{width:54px;height:54px;margin:0 auto 18px;border-radius:17px;display:flex;align-items:center;
    justify-content:center;background:linear-gradient(145deg,#5b7cfa,#3f5fe0);color:#fff;
    box-shadow:0 10px 24px rgba(79,110,247,.32)}
  .mark svg{width:28px;height:28px}
  .eyebrow{font-size:11px;letter-spacing:.16em;font-weight:700;color:#5b7cfa;text-transform:uppercase}
  h1{font-size:21px;line-height:1.35;margin:8px 0 8px;letter-spacing:-.01em}
  p{font-size:13px;color:#6b7280;margin:0 0 20px;line-height:1.7}
  .err{display:none;color:#b42318;font-size:12px;line-height:1.5;background:#fef3f2;
    border:1px solid #fecdca;border-radius:10px;padding:9px 12px;margin:0 0 14px;text-align:left}
  .err:not(:empty){display:block}
  label{display:block;text-align:left;font-size:12px;font-weight:600;color:#475569;margin-bottom:7px}
  input{width:100%;padding:14px 14px;font-size:17px;letter-spacing:6px;text-align:center;
    border:1px solid #d5dae5;border-radius:13px;outline:none;background:#fff;color:#111827;
    font-variant-numeric:tabular-nums;transition:border-color .15s,box-shadow .15s}
  input:focus{border-color:#5b7cfa;box-shadow:0 0 0 4px rgba(91,124,250,.14)}
  button{width:100%;margin-top:14px;padding:14px;font-size:15px;font-weight:650;color:#fff;
    background:linear-gradient(180deg,#5b7cfa,#4361e8);border:0;border-radius:13px;cursor:pointer;
    box-shadow:0 8px 20px rgba(79,110,247,.26);transition:transform .12s,filter .12s}
  button:active{transform:translateY(1px);filter:brightness(.97)}
  .ghost{background:#f1f4fb;color:#334155;box-shadow:none;margin-top:8px}
  .note{margin-top:18px;padding-top:15px;border-top:1px solid #edf0f6;font-size:11px;color:#94a3b8;line-height:1.6}
  .dot{display:inline-block;width:6px;height:6px;border-radius:50%;background:#22c55e;margin-right:6px;vertical-align:1px}
`;

const LINK_MARK = `<div class="mark"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.1.1l2-2a5 5 0 0 0-7.1-7.1l-1.1 1.1"/><path d="M14 11a5 5 0 0 0-7.1-.1l-2 2A5 5 0 0 0 12 20l1.1-1.1"/></svg></div>`;

export function loginPageHtml({ isPublic = false, error = '', retryAfter = 0, next = '/' } = {}) {
  const where = isPublic ? '公网地址' : '局域网地址';
  const safeNext = (/^\/(?!\/)/.test(String(next)) && !String(next).includes('\\')) ? String(next) : '/';
  const nextField = `<input type="hidden" name="next" value="${safeNext.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;')}">`;
  const err = error === 'locked'
    ? `尝试次数过多，请 ${retryAfter} 秒后重试。`
    : error ? '密码不正确，请重新输入。' : '';
  return `<!doctype html><html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="theme-color" content="#5b7cfa"><title>DSH Link · 配对验证</title><style>${PAGE_CSS}</style></head>
  <body><main class="card">${LINK_MARK}<div class="eyebrow">DSH Link</div><h1>连接到你的电脑</h1>
  <p>当前${where}受密码保护。输入电脑端显示的访问密码，即可打开与桌面完全相同的实时会话。</p>
  <div class="err">${err}</div>
  <form method="post" action="/dsh-link-login">
    ${nextField}
    <label for="token">访问密码</label>
    <input id="token" name="token" type="password" minlength="8" maxlength="64" autocomplete="off" autocapitalize="none" spellcheck="false" autofocus required placeholder="••••••••">
    <button type="submit">连接电脑</button>
  </form>
  <div class="note"><span class="dot"></span>会话数据始终留在电脑端，手机只进行实时查看与操作</div>
  </main></body></html>`;
}

export function disabledPageHtml() {
  return `<!doctype html><html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="theme-color" content="#5b7cfa"><title>DSH Link · 局域网已关闭</title><style>${PAGE_CSS}</style></head>
  <body><main class="card">${LINK_MARK}<div class="eyebrow">DSH Link</div><h1>局域网访问已关闭</h1>
  <p>电脑端暂时拒绝了局域网连接。请在「设置 → 远程连接」里重新开启局域网访问，然后返回这里。</p>
  <button onclick="location.reload()">重新检测</button>
  <div class="note">公网隧道不受此开关影响，可用公网地址继续连接</div>
  </main></body></html>`;
}

export function upstreamErrorHtml(dshPort = 3080) {
  return `<!doctype html><html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="theme-color" content="#5b7cfa"><title>DSH Link · 电脑端未就绪</title><style>${PAGE_CSS}</style></head>
  <body><main class="card">${LINK_MARK}<div class="eyebrow">DSH Link</div><h1>电脑端 DSH Web 未就绪</h1>
  <p>网关已连接，但本机 <strong>127.0.0.1:${Number(dshPort) || 3080}</strong> 没有响应。<br>请先启动桌面端 DSH Web，或确认网关的 DSH 端口设置正确。</p>
  <button onclick="location.reload()">重试连接</button>
  <button class="ghost" onclick="location.href='/dsh-link/admin'">打开网关控制台</button>
  <div class="note">会话数据保存在电脑端；电脑关机或 DSH 未运行时，手机无法访问会话</div>
  </main></body></html>`;
}

/** 生成本机可用 LAN IPv4 列表（跳过 loopback / 虚拟网卡常见段由调用方过滤）。 */
export function lanAddresses() {
  const { networkInterfaces } = requireOs();
  const out = [];
  for (const [name, list] of Object.entries(networkInterfaces())) {
    for (const item of list || []) {
      if (item.family !== 'IPv4' || item.internal) continue;
      if (/^(169\.254|127\.)/.test(item.address)) continue;
      out.push({ name, address: item.address });
    }
  }
  return out;
}

function requireOs() {
  // 避免顶层 require 污染 ESM 语义；node:os 是内置模块。
  return { networkInterfaces: osNetworkInterfaces };
}
import { networkInterfaces as osNetworkInterfaces } from 'node:os';

export function randomSessionKey() {
  return randomBytes(16).toString('hex');
}
