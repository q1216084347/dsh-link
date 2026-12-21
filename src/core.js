// dsh-link 网关基础设施：设置持久化、访问凭据、来源判定、限速、登录页。
// 本文件为本项目独立实现，参考 dsh-pocket 的威胁模型（fail-closed host 判定、
// cookie 绑定进程密钥、登录限速），不复制其源码。

import { createHash, randomInt, randomBytes, timingSafeEqual } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync, renameSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { homedir } from 'node:os';

export const LINK_NAME = 'dsh-link';
// 密码完全由系统生成：20 位大小写字母 + 数字 + 符号。
// 这里保留 regex 用于校验历史格式与登录输入，但不再提供任何手动设置入口。
export const PIN_RE = /^[A-Za-z0-9!@#$%^&*_\-+=.]{8,64}$/;
const PIN_UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const PIN_LOWER = 'abcdefghijkmnopqrstuvwxyz';
const PIN_DIGITS = '23456789';
const PIN_SYMBOLS = '!@#$%^&*_-+=';
const PIN_ALL = PIN_UPPER + PIN_LOWER + PIN_DIGITS + PIN_SYMBOLS;
const SESSION_COOKIE = 'dsh_link_session';
const COOKIE_MAX_AGE = 7 * 24 * 60 * 60;

export function dshHome(explicit) {
  return explicit || process.env.DSH_HOME || join(homedir(), '.dsh');
}

function pick(chars) {
  return chars[randomInt(0, chars.length)];
}

/** 生成 20 位强密码：大小写字母、数字、符号都至少出现一次，顺序随机。 */
export function newPin(length = 20) {
  const size = Math.max(12, Math.min(64, Number(length) || 20));
  const chars = [pick(PIN_UPPER), pick(PIN_LOWER), pick(PIN_DIGITS), pick(PIN_SYMBOLS)];
  while (chars.length < size) chars.push(pick(PIN_ALL));
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = randomInt(0, i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

function writePrivate(path, value) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, String(value), { mode: 0o600 });
  return String(value);
}

/** 先写临时文件再原子替换，避免轮换中途崩溃留下半截密码文件。 */
function writePrivateAtomic(path, value) {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
  writeFileSync(tmp, String(value), { mode: 0o600 });
  renameSync(tmp, path);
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
    /** 系统自动轮换单个密码，不绑定自定义标记，也不产生用户可设置的入口。 */
    rotatePublicPin() { return writePrivateAtomic(pinPath, newPin()); },
    /** 每次服务启动都重置两条密码；先提升代数再原子替换文件，崩溃时旧会话也会失效。 */
    rotateAllPins() {
      const publicPin = newPin();
      const lanPin = newPin();
      // 清掉历史自定义标记，避免旧配置继续影响轮换判断。
      save({
        publicEpoch: Number(settings.getCredentialEpoch('public')) + 1,
        lanEpoch: Number(settings.getCredentialEpoch('lan')) + 1,
        publicPinCustom: undefined,
        lanPinCustom: undefined,
      });
      writePrivateAtomic(pinPath, publicPin);
      writePrivateAtomic(lanPinPath, lanPin);
      return { publicPin, lanPin };
    },
    getCredentialEpoch(kind) {
      const key = kind === 'public' ? 'publicEpoch' : 'lanEpoch';
      return String(Number(load()[key]) || 0);
    },
    bumpCredentialEpoch(kind) {
      const key = kind === 'public' ? 'publicEpoch' : 'lanEpoch';
      const next = Number(settings.getCredentialEpoch(kind)) + 1;
      save({ [key]: next });
      return next;
    },
    /** 安全停服标记：待下次启动消费；lastSecurityLock 仅用于控制台展示。 */
    getSecurityLock() {
      const value = load().securityLock;
      return value && typeof value === 'object' ? value : null;
    },
    getLastSecurityLock() {
      const value = load().lastSecurityLock;
      return value && typeof value === 'object' ? value : null;
    },
    setSecurityLock(info = {}) {
      const lock = {
        reason: String(info.reason || '检测到疑似攻击'),
        count: Number(info.count) || 0,
        at: Number(info.at) || Date.now(),
        scope: String(info.scope || 'unknown'),
      };
      save({ securityLock: lock, lastSecurityLock: lock });
      return lock;
    },
    clearSecurityLock() { save({ securityLock: undefined }); },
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
      const publicPin = settings.getPublicPin();
      const lanPin = settings.getLanPin();
      settings.bumpCredentialEpoch('public');
      settings.bumpCredentialEpoch('lan');
      return {
        publicPin,
        lanPin,
        publicEpoch: settings.getCredentialEpoch('public'),
        lanEpoch: settings.getCredentialEpoch('lan'),
      };
    },
  };

  // 一次性升级旧版纯数字密码（包括被标记为自定义的）：数字 PIN 熵太低，
  // 自动换成大小写字母 + 数字 + 符号的强密码，并使旧会话失效。
  if (!load().pinPolicyUpgraded) {
    for (const [kind, path] of [['public', pinPath], ['lan', lanPinPath]]) {
      const current = readPinFile(path);
      if (current && /^[0-9]+$/.test(current)) {
        writePrivate(path, newPin());
        settings.bumpCredentialEpoch(kind);
      }
    }
    save({ pinPolicyUpgraded: true });
  }
  return settings;
}

/** 从 Host 头提取主机名（去掉端口与 IPv6 方括号）。 */
export function hostName(rawHost) {
  const name = String(rawHost ?? '').trim().toLowerCase();
  if (name.startsWith('[')) {
    const end = name.indexOf(']');
    return end >= 0 ? name.slice(1, end) : '';
  }
  // 无方括号的 IPv6 字面量（如 ::1）末段也可能只有数字，不能当端口剥掉。
  if (name.indexOf(':') !== name.lastIndexOf(':')) return name;
  return name.replace(/:\d+$/, '');
}

/** Host 分类：fail closed —— 空 Host 按公网处理，绝不当成 loopback。 */
export function classifyHost(rawHost) {
  const name = hostName(rawHost);
  if (!name) return 'public';
  if (name === 'localhost' || name === '0.0.0.0') return 'loopback';
  // IPv4-mapped IPv6 先按映射后的地址判断，避免 ::ffff:127.0.0.1 被误判为公网或未知 IPv6。
  let ip = name;
  if (ip.toLowerCase().startsWith('::ffff:')) ip = ip.slice(7);
  if (ip === '::1' || /^127\./.test(ip)) return 'loopback';
  if (/^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1(?:0\d|1\d|2[0-7]))\.)/.test(ip)) return 'lan';
  if (/^(?:fe80:|f[cd][0-9a-f]{2}:)/i.test(ip) && ip.includes(':')) return 'lan';
  // 其它 IPv6 字面量（含全球单播地址）一律按公网处理：旧逻辑把所有含冒号的 Host
  // 都当 loopback，全球 IPv6 地址会绕过认证，属于 fail-open。
  if (ip.includes(':')) return 'public';
  if (ip.endsWith('.local') || !ip.includes('.')) return 'lan';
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

/**
 * 策略用 Host：源地址等级高于 Host 声明时，用不可伪造的源地址替代。
 * 公网入口只可能来自 cloudflared 的 loopback 回连；LAN/公网源声称公网域名
 * 一律按真实源地址处理，避免用隧道域名绕过「局域网已关闭」等 LAN 策略。
 */
export function policyHost(req, host) {
  const actual = classifySource(req?.socket?.remoteAddress);
  if (!actual) return host;
  const claimed = classifyHost(host);
  if (actual === 'loopback') return host;
  if (claimed === 'public' || RANK[actual] > RANK[claimed]) {
    let addr = String(req.socket.remoteAddress);
    if (addr.toLowerCase().startsWith('::ffff:')) addr = addr.slice(7);
    return addr;
  }
  return host;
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

function sessionTokenValue(_pin, sessionKey, kind, epoch = 0) {
  // 会话不直接绑定密码：快速隧道启动时会自动轮换公网密码，已登录控制台不应被踢下线。
  // 但绑定凭据代数：服务启动/重置时系统会轮换密码并提升代数，旧会话立即失效。
  return createHash('sha256').update(`${sessionKey}:${kind}:${epoch}`).digest('hex');
}

/** 用恒定时间比较用户提交的密码；用于登录表单与配对预校验。 */
export function checkPin(pin, { host, settings }) {
  const kind = classifyHost(host);
  const expected = kind === 'public' ? settings.getPublicPin() : settings.getLanPin();
  return safeEqual(String(pin ?? ''), expected);
}

/**
 * 访问判定。返回 { protected, token, ok, kind }。
 * ?token= 与 cookie 都支持；cookie 绑定进程 sessionKey，DSH 重启后自然失效。
 */
export function checkAccess(req, { host, sessionKey, settings, requireAuth = false }) {
  const kind = classifyHost(host);
  // 管理接口即使 LAN 密码验证关闭也必须先登录；本机 loopback 仍保持免密管理面。
  const protectedHost = kind === 'public'
    || (kind === 'lan' && (settings.lanAuthEnabled || requireAuth));
  const token = kind === 'public' ? settings.getPublicPin() : settings.getLanPin();
  if (!protectedHost) return { protected: false, token, ok: true, kind };
  const cookies = parseCookies(req.headers?.cookie);
  const expected = sessionTokenValue(token, sessionKey, kind, settings.getCredentialEpoch?.(kind) ?? 0);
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

export function sessionCookie(pin, sessionKey, kind, epoch = 0) {
  return `${SESSION_COOKIE}=${sessionTokenValue(pin, sessionKey, kind, epoch)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${COOKIE_MAX_AGE}`;
}

export function createRateLimiter({
  windowMs = 60_000, maxFailures = 5, lockMs = 60_000,
  globalMax = 50, globalLockMs = 30_000,
  attackThreshold = 15, attackWindowMs = windowMs,
  // 默认与 maxFailures 对齐：单 IP 被封禁时其计数正好达到攻击判定线，
  // 再叠加同入口全局阈值，才能区分「普通封禁」与「分布式爆破」。
  perIpAttackThreshold = 5,
  onAttack = () => {},
} = {}) {
  // 所有计数都按入口隔离：LAN 的爆破不能锁住公网，公网爆破也不能影响局域网。
  const failuresByKind = new Map();
  const locksByKind = new Map();
  const globalLocksByKind = new Map();
  const globalByKind = new Map();
  const attackByKind = new Map();

  function mapFor(map, kind) {
    let bucket = map.get(kind);
    if (!bucket) { bucket = new Map(); map.set(kind, bucket); }
    return bucket;
  }

  function recordAttack(ip, kind) {
    const now = Date.now();
    let attack = attackByKind.get(kind);
    if (!attack || now - attack.start > attackWindowMs) {
      attack = { count: 0, start: now, fired: false };
      attackByKind.set(kind, attack);
    }
    attack.count += 1;
    const rec = mapFor(failuresByKind, kind).get(ip);
    const perIp = rec && now - rec.start <= windowMs ? rec.count : 0;
    const bucket = globalByKind.get(kind);
    const globalCount = bucket && now - bucket.start <= attackWindowMs ? bucket.count : 0;
    // 必须同时满足「单 IP 持续失败」和「同入口整体失败」，避免单个分布式来源成为 Kill Switch。
    if (!attack.fired && perIp >= perIpAttackThreshold && globalCount >= attackThreshold) {
      attack.fired = true;
      try {
        onAttack({ ip, kind, count: perIp, globalCount, windowMs: attackWindowMs });
      } catch { /* 保护回调不能影响限速 */ }
    }
  }

  return {
    status(ip, kind = 'lan') {
      const now = Date.now();
      const global = globalLocksByKind.get(kind);
      if (global && global.until > now) {
        return { locked: true, retryAfter: Math.ceil((global.until - now) / 1000) };
      }
      const until = locksByKind.get(kind)?.get(ip) ?? 0;
      if (until > now) return { locked: true, retryAfter: Math.ceil((until - now) / 1000) };
      return { locked: false, retryAfter: 0 };
    },
    record(ip, kind = 'lan') {
      const now = Date.now();
      const failures = mapFor(failuresByKind, kind);
      const locks = mapFor(locksByKind, kind);
      let rec = failures.get(ip);
      if (!rec || now - rec.start > windowMs) rec = { count: 0, start: now };
      rec.count += 1;
      failures.set(ip, rec);
      let global = globalLocksByKind.get(kind);
      if (!global || now - global.start > windowMs) {
        global = { count: 0, start: now, until: global?.until || 0 };
      }
      global.count += 1;
      let bucket = globalByKind.get(kind);
      if (!bucket || now - bucket.start > attackWindowMs) {
        bucket = { count: 0, start: now };
        globalByKind.set(kind, bucket);
      }
      bucket.count += 1;
      if (rec.count >= maxFailures) locks.set(ip, now + lockMs);
      if (global.count >= globalMax) global.until = now + globalLockMs;
      globalLocksByKind.set(kind, global);
      recordAttack(ip, kind);
      if (failures.size > 2000) {
        for (const [k, v] of failures) if (now - v.start > windowMs) failures.delete(k);
      }
      if (globalByKind.size > 32) {
        for (const [k, v] of globalByKind) if (now - v.start > attackWindowMs) globalByKind.delete(k);
      }
      if (globalLocksByKind.size > 32) {
        for (const [k, v] of globalLocksByKind) if (now - v.start > windowMs) globalLocksByKind.delete(k);
      }
    },
    clear(ip, kind = 'lan') {
      failuresByKind.get(kind)?.delete(ip);
      locksByKind.get(kind)?.delete(ip);
    },
  };
}

/**
 * 只对已知来源回显 ACAO：PWA 同源、APK 的 file://(Origin: null)、
 * 本机调试 origin，以及非敏感探测接口所需的私网来源。绝不返回 '*'。
 */
export function corsHeaders(req, { host = '', sensitive = false } = {}) {
  const origin = String(req.headers?.origin ?? '').trim();
  const headers = { vary: 'Origin' };
  if (!origin) return headers;
  if (origin === 'null') return { ...headers, 'access-control-allow-origin': 'null' };
  const normalized = origin.replace(/\/$/, '');
  let url;
  try { url = new URL(normalized); } catch { return headers; }
  const localOrigins = new Set([
    'capacitor://localhost', 'ionic://localhost',
    'http://localhost', 'https://localhost',
    'http://127.0.0.1', 'https://127.0.0.1',
  ]);
  const requestHost = hostName(host);
  const sameHost = ['http:', 'https:'].includes(url.protocol) && url.hostname === requestHost;
  let allowed = sameHost || localOrigins.has(normalized);
  if (!sensitive) {
    const originKind = classifyHost(url.hostname);
    if (originKind === 'loopback' || originKind === 'lan' || url.hostname.endsWith('.local')) allowed = true;
  }
  return allowed ? { ...headers, 'access-control-allow-origin': normalized } : headers;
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

function cleanNext(value) {
  let next = String(value ?? '/');
  try {
    const u = new URL(next, 'http://x');
    if (u.searchParams.has('token')) {
      u.searchParams.delete('token');
      next = `${u.pathname}${u.search}${u.hash}`;
    }
  } catch { /* ignore */ }
  return (/^\/(?!\/)/.test(next) && !next.includes('\\')) ? next : '/';
}

export function loginPageHtml({ isPublic = false, error = '', retryAfter = 0, next = '/' } = {}) {
  const where = isPublic ? '公网地址' : '局域网地址';
  const safeNext = cleanNext(next);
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
    <input id="token" name="token" type="password" minlength="8" maxlength="64" autocomplete="current-password" autocapitalize="off" spellcheck="false" autofocus required placeholder="字母 + 数字 + 符号">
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
