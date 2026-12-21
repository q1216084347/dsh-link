// 桌面 DSH 直连：让手机代理到「桌面进程自身」的 Web 服务，而不是另起一个 web profile。
// 这样会话事件跑在同一个进程内，正在进行中的对话也能实时跟随。
//
// DSH 的浏览器会话认证见 @deepseek-ai/dsh-client-connection 的 browser-auth.ts：
// 启动 token 只在进程内存里，但签名 secret 持久存在 $DSH_HOME/.credentials.yaml，
// 同一个 home 下的 desktop / web 进程共用它。用它签发 authority 绑定的 v1 cookie
// 即可通过桌面 Web 的认证，无需拿到只在进程启动时打印一次的 token。
//
// 识别端口【不能】依赖认证页文案：文案会随 DSH 版本变化（旧版
// "dsh web authentication required"，新版 "Connect to this Host"）。
// 可靠判据是密码学事实——用凭据里的 secret 签发的 cookie，能把该端口从
// 「需要认证」变成 200 HTML 页面。只有持有同一把密钥的 DSH Web 才能通过。

import { createHash, createHmac } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { join } from 'node:path';

const CREDENTIAL_SECTION = /^\s*client-connection\/browser-session:\s*$/;
const SECRET_LINE = /^\s*secret:\s*(\S+)\s*$/;
// 仅用于诊断输出，不作为判定条件（见文件头说明）。
const AUTH_HINT = /dsh web authentication required|connect to this host/i;

function base64url(value) {
  return Buffer.from(value).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function decodeBase64url(value) {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return null;
  const pad = '='.repeat((4 - (value.length % 4)) % 4);
  try { return Buffer.from(value.replace(/-/g, '+').replace(/_/g, '/') + pad, 'base64'); } catch { return null; }
}

/** 读取 DSH home 中持久化的浏览器会话签名密钥。 */
export async function readBrowserSecret(home) {
  const text = await readFile(join(home, '.credentials.yaml'), 'utf8');
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if (!CREDENTIAL_SECTION.test(lines[i])) continue;
    for (let j = i + 1; j < Math.min(i + 12, lines.length); j += 1) {
      const match = lines[j].match(SECRET_LINE);
      if (!match) continue;
      const secret = decodeBase64url(match[1]);
      if (secret && secret.length === 32) return secret;
      return null;
    }
  }
  return null;
}

/** 签发一个绑定 authority 的 DSH Web v1 会话 cookie。 */
export function signDesktopCookie(secret, authority, { ttlMs = 24 * 60 * 60 * 1000, now = Date.now() } = {}) {
  if (!secret || !authority) return '';
  const issuedAt = now;
  const expiresAt = now + ttlMs;
  const body = base64url(JSON.stringify({ version: 1, authority, issuedAt, expiresAt }));
  const signature = base64url(createHmac('sha256', secret).update(body).digest());
  const name = 'dsh-auth-' + base64url(createHash('sha256').update(authority).digest());
  return `${name}=v1.${body}.${signature}`;
}

/** 列出本机 loopback 上正在监听的端口（供发现与诊断脚本共用）。 */
export function listListeningPorts() {
  return new Promise((resolve) => {
    const done = (ports) => resolve([...new Set(ports)].sort((a, b) => a - b));
    if (process.platform === 'win32') {
      execFile('netstat', ['-ano', '-p', 'TCP'], {
        windowsHide: true, timeout: 6000, encoding: 'utf8', maxBuffer: 4 * 1024 * 1024,
      }, (err, stdout) => {
        if (err || !stdout) return done([]);
        const ports = [];
        for (const line of stdout.split(/\r?\n/)) {
          const match = line.match(/^\s*TCP\s+(?:127\.0\.0\.1|\[::1\]):(\d+)\s+\S+\s+LISTENING\s+/i);
          if (match) ports.push(Number(match[1]));
        }
        done(ports);
      });
      return;
    }
    // 非 Windows：优先 ss，其次直接窥探常见高位端口段。
    execFile('ss', ['-ltnH'], { timeout: 6000, encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 }, (err, stdout) => {
      if (err || !stdout) return done([]);
      const ports = [];
      for (const line of stdout.split(/\r?\n/)) {
        const match = line.match(/(?:127\.0\.0\.1|\[::1\]):(\d+)\s/);
        if (match) ports.push(Number(match[1]));
      }
      done(ports);
    });
  });
}

function titleOf(html) {
  return (String(html).match(/<title[^>]*>([^<]*)<\/title>/i) || [])[1]?.trim() || '';
}

// 本机常有多个无关服务（WorkBuddy daemon、editor_sdk 等）同样返回 401，
// 但它们是 JSON / 纯文本 API 错误，不是 DSH Web 的 HTML 认证页。
// 只有「已知认证文案」或「HTML 页面」才算疑似 DSH Web；否则不得计入
// 「密钥被拒」，避免误导日志和无意义的凭据重读重试。
function looksLikeDshChallenge(contentType, body) {
  if (AUTH_HINT.test(body)) return true;
  return String(contentType || '').toLowerCase().includes('html');
}

// 前端挂载点会随框架升级变化（root / app / ...），做宽松判断：是 HTML 文档页面即可。
// 真正的唯一性由「凭据签名通过」保证，页面结构只作为辅助特征。
function looksLikeDshPage(html) {
  if (!html) return false;
  if (/<div[^>]+id=["'](?:root|app|__next)["']/i.test(html)) return true;
  return /<!doctype\s+html|<html[\s>]/i.test(html) && /<(?:div|script|body)[\s>]/i.test(html);
}

/**
 * 探测单个 loopback 端口是否为桌面 DSH Web。
 * 返回结构化结果（即使失败也带原因），供发现逻辑与诊断脚本共用。
 *
 * 判据与认证文案无关：
 *   1) 裸请求返回 401/403（需要认证）；
 *   2) 用凭据 secret 签发的 cookie 能让同一个请求变成 200；
 *   3) 返回内容是 HTML 页面。
 * 只有持有同一把 secret 的 DSH Web 才能同时满足，文案/标题怎么变都不影响。
 */
export async function probeDesktopWebPort(port, secret, { timeoutMs = 1200, retries = 0, _attempt = 0 } = {}) {
  const authority = `127.0.0.1:${port}`;
  const url = `http://${authority}/`;
  const result = {
    port, authority, bareStatus: null, authedStatus: null,
    title: '', challenge: '', verified: false, reason: '', isHtmlChallenge: false,
  };
  try {
    const bare = await fetch(url, {
      headers: { host: authority, 'user-agent': 'dsh-link-probe' }, redirect: 'manual', signal: AbortSignal.timeout(timeoutMs),
    });
    result.bareStatus = bare.status;
    const bareBody = await bare.text();
    result.challenge = titleOf(bareBody) || (AUTH_HINT.test(bareBody) ? 'auth-challenge' : '');

    if (bare.status !== 401 && bare.status !== 403) {
      result.reason = 'not-auth-required';
      return result;
    }
    // 关键过滤：本机其它服务（WorkBuddy daemon / editor_sdk 等）也常返回 401，
    // 但它们是 JSON/纯文本，不是 DSH 的 HTML 认证页。这类端口即使签名后仍 401，
    // 也绝不能计入「密钥被拒」，否则发现逻辑会误报「DSH 升级了认证协议」。
    // 真正丢失密钥的 DSH Web 裸请求是 HTML 认证页，可被下面判据捕获。
    result.isHtmlChallenge = looksLikeDshChallenge(bare.headers.get('content-type'), bareBody);
    if (!result.isHtmlChallenge) { result.reason = 'non-dsh-challenge'; return result; }
    if (!secret) { result.reason = 'no-secret'; return result; }

    const cookie = signDesktopCookie(secret, authority);
    const authed = await fetch(url, {
      headers: { host: authority, cookie, 'user-agent': 'dsh-link-probe' }, redirect: 'manual', signal: AbortSignal.timeout(timeoutMs),
    });
    result.authedStatus = authed.status;
    if (authed.status !== 200) {
      // 诊断：HTML 认证页 + 我们的密钥签名被拒 → 多半是 DSH 换了认证协议或正在重启写凭据。
      result.reason = 'auth-rejected';
      return result;
    }
    const html = await authed.text();
    result.title = titleOf(html);
    if (!looksLikeDshPage(html)) { result.reason = 'not-dsh-page'; return result; }
    result.verified = true;
    result.reason = 'verified';
    return result;
  } catch (err) {
    // 本机 DSH Web 在负载高时会偶发超时 / ECONNRESET（实测 3 次里 1 次）。
    // 这类是瞬态错误，不是「未发现」：短暂退避后重探一次，避免误判并减少网关抖动。
    const transient = /TimeoutError|ECONNRESET|ECONNREFUSED|EPIPE|ETIMEDOUT|UND_ERR_SOCKET/i
      .test(`${err?.name || ''} ${err?.code || ''} ${err?.cause?.code || ''}`);
    if (transient && _attempt < retries) {
      await new Promise((resolve) => setTimeout(resolve, 120 * (_attempt + 1)));
      return probeDesktopWebPort(port, secret, { timeoutMs, retries, _attempt: _attempt + 1 });
    }
    result.reason = `error:${err?.name || 'unknown'}`;
    return result;
  }
}

/**
 * 发现桌面 DSH 的 Web 端口。桌面进程每次启动会随机选端口，
 * 因此按「本机监听端口 + 凭据签名验证」识别，不写死端口、不看认证文案。
 */
export async function discoverDesktopWeb({ home, secret, excludePorts = [], log = () => {}, listPorts = listListeningPorts } = {}) {
  let key = secret || (home ? await readBrowserSecret(home).catch(() => null) : null);
  if (!key) { log('dsh-link: 未找到 DSH 浏览器会话密钥'); return null; }
  const candidates = (await listPorts()).filter((p) => !excludePorts.includes(p));
  // 桌面 DSH 通常是较高端口，先试高位以提高命中速度；并发限制避免瞬时打开太多连接。
  const ordered = [...candidates].sort((a, b) => b - a);

  let rejected = [];
  // DSH 重启/升级时会更换会话密钥，且凭据文件可能比新端口晚写入（网关先就绪的竞态）。
  // 若端口需要认证但拒绝当前密钥，重读凭据并用新密钥再试，别急着判定「认证协议升级」。
  for (let attempt = 0; attempt < 3; attempt += 1) {
    rejected = [];
    for (let i = 0; i < ordered.length; i += 12) {
      const batch = ordered.slice(i, i + 12);
      const results = await Promise.all(batch.map((p) => probeDesktopWebPort(p, key)));
      const hit = results.find((r) => r.verified);
      if (hit) { log(`dsh-link: 已发现桌面 DSH Web :${hit.port}`); return { ...hit, secret: key }; }
      rejected.push(...results.filter((r) => r.reason === 'auth-rejected'));
    }
    if (!rejected.length || !home) break;

    const fresh = await readBrowserSecret(home).catch(() => null);
    if (fresh && !fresh.equals(key)) {
      log('dsh-link: 检测到 DSH 会话密钥已更新，用新密钥重新发现');
      key = fresh;
      continue;
    }
    // 密钥暂时没变，可能 DSH 还在写凭据，短等后再确认一次。
    if (attempt < 2) await new Promise((resolve) => setTimeout(resolve, 600));
    const later = await readBrowserSecret(home).catch(() => null);
    if (later && !later.equals(key)) { key = later; continue; }
    break;
  }
  if (rejected.length) {
    log(`dsh-link: 端口 ${rejected.map((r) => ':' + r.port).join(', ')} 需要认证但拒绝当前密钥（DSH 可能正在重启，或升级了认证协议）`);
  }
  log('dsh-link: 未发现可用的桌面 DSH Web');
  return null;
}

/** 校验当前端口是否仍是桌面 DSH Web；用于后台自动跟随端口变化。 */
export async function verifyDesktopWeb(port, secret, { timeoutMs = 2500, retries = 2 } = {}) {
  if (!port || !secret) return false;
  return (await probeDesktopWebPort(port, secret, { timeoutMs, retries })).verified;
}

/** 列出候选 home 下可发现的资源，仅用于诊断（不输出密钥）。 */
export async function describeDesktopAuth(home) {
  const secret = await readBrowserSecret(home).catch(() => null);
  return { secretAvailable: !!secret };
}
