// cloudflared 隧道管理：快速隧道（随机 trycloudflare.com）与命名隧道（固定域名）。
// 二进制只下载到工作区 .cache/bin；启动子进程时剔除代理环境变量，避免边缘连接被本地代理掐断。

import { spawn, execFileSync as childExecFileSync } from 'node:child_process';
import { existsSync, mkdirSync, createWriteStream, chmodSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { get as httpsGet } from 'node:https';
import { get as httpGet } from 'node:http';

const CACHE_BIN = join(process.cwd(), '.cache', 'bin');
const URL_RE = /https:\/\/[a-z0-9-]+\.trycloudflare\.com/i;

function safeOutput(text, secret = '') {
  let lines = String(text || '').replace(/\r/g, '\n').split('\n').map((x) => x.trim()).filter(Boolean);
  if (secret) lines = lines.map((x) => x.split(secret).join('***'));
  // cloudflared 免责声明是超长的一行，从头部截断会把真正的错误行挤掉；保留尾部。
  return lines.slice(-6).join(' | ').slice(-500);
}

function explainFailure(text, code, secret = '') {
  // 关键错误（如 429）必须基于完整输出判断，不能依赖被截断的展示文本。
  const raw = String(text || '').replace(/\r/g, '\n');
  const masked = secret ? raw.split(secret).join('***') : raw;
  if (/status\s*429|429\s*(?:too many requests|rate)/i.test(masked)) {
    return 'Cloudflare 快速隧道申请被限流（HTTP 429），请稍后再试；频繁开关会触发，长期公网访问建议配置命名隧道。';
  }
  const detail = safeOutput(masked);
  if (/permission denied|access is denied|cannot run|not recognized/i.test(detail)) {
    return `cloudflared 无法启动：${detail || code}`;
  }
  if (/failed to connect|connection refused|dial tcp|no such host|lookup .*failure|proxy/i.test(detail)) {
    return `无法连接 Cloudflare 边缘，请检查网络或代理设置：${detail || code}`;
  }
  return detail ? `${detail}（cloudflared 退出：${code}）` : `cloudflared exited (${code})`;
}

function cleanEnv(extra = {}) {
  const env = { ...process.env };
  for (const key of Object.keys(env)) {
    if (/^(http|https|all|no)_proxy$/i.test(key)) delete env[key];
  }
  env.TEMP = join(process.cwd(), '.cache', 'tmp');
  env.TMP = env.TEMP;
  env.TMPDIR = env.TEMP;
  mkdirSync(env.TEMP, { recursive: true });
  return { ...env, ...extra };
}

function which(name) {
  const cmd = process.platform === 'win32' ? 'where' : 'which';
  try {
    return childExecFileSync(cmd, [name], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] })
      .split(/\r?\n/).map((s) => s.trim()).find((s) => s && existsSync(s)) || null;
  } catch { return null; }
}

function download(url, dest) {
  return new Promise((resolve, reject) => {
    mkdirSync(dirname(dest), { recursive: true });
    const getter = url.startsWith('https') ? httpsGet : httpGet;
    const req = getter(url, { headers: { 'user-agent': 'dsh-link' } }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        download(res.headers.location, dest).then(resolve, reject);
        return;
      }
      if (res.statusCode !== 200) {
        res.resume();
        reject(new Error(`download ${url} -> HTTP ${res.statusCode}`));
        return;
      }
      const tmp = `${dest}.part`;
      const out = createWriteStream(tmp);
      pipeline(res, out).then(() => {
        try { chmodSync(tmp, 0o755); } catch { /* ignore */ }
        // rename 由调用方完成，避免同路径并发覆盖。
        resolve(tmp);
      }, reject);
    });
    req.on('error', reject);
    req.setTimeout(60_000, () => req.destroy(new Error('download timeout')));
  });
}

export async function resolveCloudflared(settings, log = () => {}) {
  const configured = settings.cloudflaredPath;
  if (configured && existsSync(configured)) return configured;
  if (process.env.DSH_LINK_CLOUDFLARED && existsSync(process.env.DSH_LINK_CLOUDFLARED)) {
    return process.env.DSH_LINK_CLOUDFLARED;
  }
  const name = process.platform === 'win32' ? 'cloudflared.exe' : 'cloudflared';
  const fromPath = which(process.platform === 'win32' ? 'cloudflared.exe' : 'cloudflared');
  if (fromPath) return fromPath;
  const local = join(CACHE_BIN, name);
  if (existsSync(local)) return local;
  const arch = process.arch === 'x64' ? 'amd64' : process.arch;
  const os = process.platform === 'win32' ? 'windows' : process.platform === 'darwin' ? 'darwin' : 'linux';
  const url = `https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-${os}-${arch}${os === 'windows' ? '.exe' : ''}`;
  log(`dsh-link: downloading cloudflared -> ${local}`);
  const tmp = await download(url, local);
  const { renameSync } = await import('node:fs');
  renameSync(tmp, local);
  return local;
}

function forceKill(target) {
  if (!target?.pid) return;
  try {
    if (process.platform === 'win32') {
      spawn('taskkill', ['/PID', String(target.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
    } else {
      process.kill(target.pid, 'SIGKILL');
    }
  } catch { /* ignore */ }
}

export function createTunnelManager({ port, settings, log = () => {}, onReady = () => {}, spawnProcess = spawn } = {}) {
  let child = null;
  let url = null;
  let mode = 'quick';
  let phase = 'idle';
  let error = null;
  let metricsPort = null;
  let healthTimer = null;
  let misses = 0;
  let startingPromise = null;
  let stoppingPromise = null;
  let generation = 0;
  let stopRequested = false;
  // 记录所有 stop 调用（含重复调用），用于区分健康检查重建与用户手动关闭。
  let stopCallCount = 0;
  // 命名隧道 token 只经环境变量传给 cloudflared，避免出现在进程参数/任务管理器中。
  let tunnelEnv = {};

  function setState(next, extra = {}) {
    phase = next;
    if ('url' in extra) url = extra.url;
    if ('error' in extra) error = extra.error;
  }

  function argsFor(selectedMode) {
    tunnelEnv = {};
    if (selectedMode === 'named') {
      const token = settings.tunnelToken;
      if (!token) throw new Error('命名隧道需要先填写 Tunnel Token');
      const hostname = settings.tunnelHostname;
      // 命名隧道的公网地址由 Cloudflare 控制台配置，URL 只能由用户填写。
      if (hostname) url = `https://${hostname}`;
      tunnelEnv.TUNNEL_TOKEN = token;
      return ['tunnel', '--no-autoupdate', 'run'];
    }
    metricsPort = 47_000 + (port % 1000);
    return [
      'tunnel', '--no-autoupdate',
      '--metrics', `127.0.0.1:${metricsPort}`,
      '--url', `http://127.0.0.1:${port}`,
    ];
  }

  function parseUrl(text) {
    const found = text.match(URL_RE);
    return found ? found[0] : null;
  }

  /**
   * 启动隧道。wait=false 时立即返回当前阶段，由调用方轮询 status；
   * 这样控制台能立刻显示“下载中/连接中”，不会被长时间阻塞。
   */
  async function start({ mode: requested, wait = true } = {}) {
    if (stoppingPromise) await stoppingPromise;
    if (child && !child.killed && !stopRequested) return status();
    if (startingPromise) return wait ? startingPromise : status();

    const gen = ++generation;
    stopRequested = false;
    const task = (async () => {
      try {
        selectedMode(requested);
        error = null;
        setState('downloading');
        const binary = await resolveCloudflared(settings, log);
        if (gen !== generation) return status();

        const args = argsFor(mode);
        setState('starting');
        child = spawnProcess(binary, args, {
          env: cleanEnv(tunnelEnv),
          stdio: ['ignore', 'pipe', 'pipe'],
          windowsHide: true,
        });
        let buffer = '';
        const onOutput = (chunk) => {
          if (gen !== generation) return;
          const text = chunk.toString();
          buffer += text;
          if (buffer.length > 20_000) buffer = buffer.slice(-10_000);
          if (!url) {
            const found = parseUrl(buffer);
            if (found) {
              url = found;
              setState('running');
              settings.setAutoTunnel(true);
              onReady(mode, url);
            }
          }
        };
        child.stdout.on('data', onOutput);
        child.stderr.on('data', onOutput);
        child.once('error', (err) => {
          if (gen !== generation || !child) return;
          const reason = err?.message || String(err);
          error = explainFailure(`${buffer}\n${reason}`, reason, settings.tunnelToken);
          setState('failed', { error });
          child = null;
        });
        child.once('exit', (code) => {
          if (gen !== generation || !child) return;
          error = explainFailure(buffer, code, settings.tunnelToken);
          setState('failed', { error });
          url = null;
          child = null;
        });
        // 等待 URL 注册完成；命名隧道用用户填写的 hostname，无需等日志。
        const deadline = Date.now() + 90_000;
        while (!url && Date.now() < deadline && child && !child.killed) {
          await new Promise((r) => setTimeout(r, 500));
          if (gen !== generation) return status();
          if (mode === 'named') break;
        }
        if (gen !== generation) return status();
        if (!url && mode === 'named') {
          setState('running');
          settings.setAutoTunnel(true);
          onReady(mode, url);
        }
        if (!url && !error) {
          const detail = safeOutput(buffer, settings.tunnelToken);
          error = detail ? `隧道启动超时，未获取到公网地址：${detail}` : '隧道启动超时，未获取到公网地址';
          setState('failed', { error });
        }
        if (url) startHealthCheck(gen);
        return status();
      } catch (err) {
        if (gen !== generation) return status();
        error = err?.message || String(err);
        setState('failed', { error });
        return status();
      }
    })();

    startingPromise = task;
    const clear = () => { if (startingPromise === task) startingPromise = null; };
    task.then(clear, clear);
    if (!wait) {
      void task.catch(() => {});
      return status();
    }
    return await task;
  }

  function selectedMode(requested) {
    mode = requested || settings.tunnelMode;
    settings.setTunnelMode(mode);
  }

  /**
   * 关闭隧道：等子进程真正退出，并让进行中的启动/健康检查失效。
   * wait=false + delayMs 用于「请求本身正经公网隧道进来」的场景：先让 HTTP 响应送出去，
   * 再断开 cloudflared，否则浏览器会因为连接被掐断而误判为关闭失败。
   */
  function stop({ keepAuto = false, wait = true, delayMs = 0 } = {}) {
    stopCallCount += 1;
    // 即使上一次 stop 还在进行，用户这次明确关闭也必须落实：取消自动重连，
    // 否则健康检查发起的 stop 结束后 autoTunnel 仍为 true，重启服务隧道会“复活”。
    stopRequested = true;
    if (!keepAuto) settings.setAutoTunnel(false);
    if (stoppingPromise) return wait ? stoppingPromise : status();
    const gen = ++generation;
    if (healthTimer) { clearInterval(healthTimer); healthTimer = null; }
    misses = 0;

    const target = child;
    if (!target) {
      // 进程尚未 spawn 时也要让进行中的启动任务失效，否则紧接着的 start()
      // 会因为 startingPromise 仍在而直接返回 idle，出现“关掉后再开没反应”。
      startingPromise = null;
      url = null;
      metricsPort = null;
      setState('idle');
      return Promise.resolve(status());
    }

    child = null;
    setState('stopping');
    stoppingPromise = new Promise((resolve) => {
      let settled = false;
      let killTimer = null;
      const finish = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (killTimer) clearTimeout(killTimer);
        target.off('exit', finish);
        resolve();
      };
      const timer = setTimeout(() => { forceKill(target); finish(); }, Math.max(3000, delayMs + 3000));
      target.once('exit', finish);
      const doKill = () => { try { target.kill(); } catch { /* ignore */ } };
      if (delayMs > 0) killTimer = setTimeout(doKill, delayMs);
      else doKill();
    }).then(() => {
      stoppingPromise = null;
      if (gen === generation) {
        url = null;
        metricsPort = null;
        setState('idle');
      }
      return status();
    });
    if (!wait) {
      void stoppingPromise.catch(() => {});
      return status();
    }
    return stoppingPromise;
  }

  async function health() {
    if (!metricsPort) return { ok: true };
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    try {
      const res = await fetch(`http://127.0.0.1:${metricsPort}/ready`, { signal: controller.signal });
      const body = await res.json();
      const connections = body.readyConnections ?? 0;
      return { ok: connections > 0, connections };
    } catch (err) {
      return { ok: false, error: err?.message || String(err) };
    } finally {
      clearTimeout(timer);
    }
  }

  function startHealthCheck(gen) {
    if (healthTimer) clearInterval(healthTimer);
    healthTimer = setInterval(async () => {
      // 用户手动关闭或新一轮启动后，旧的健康检查不得再重建隧道。
      if (gen !== generation || stopRequested || !child) return;
      const h = await health();
      if (gen !== generation || stopRequested || !child) return;
      if (h.ok) { misses = 0; return; }
      misses += 1;
      log(`dsh-link: tunnel health miss ${misses}`);
      if (misses < 3) return;
      misses = 0;
      log('dsh-link: rebuilding tunnel after health failures');
      // 只有这一次 stop 完全由健康检查发起时才允许重建；期间用户点了关闭
      // （或又来一次 stop）就放弃，避免隧道在“已关闭”之后复活。
      const stopCallsBefore = stopCallCount;
      await stop({ keepAuto: true });
      if (stopCallCount !== stopCallsBefore + 1) return;
      try { await start({ mode, wait: false }); } catch (err) { log(`dsh-link: tunnel rebuild failed ${err.message}`); }
    }, 20_000);
    healthTimer.unref?.();
  }

  async function restore() {
    // 公网默认关闭：即使上次会话开启过隧道（autoTunnel 残留 true），重启后也不自动拉起。
    // 需要公网时必须由用户显式开启（控制台「开启公网」按钮或 CLI --public）。
    // 同时清掉残留标记，让 status().autoRestore 与实际行为一致。
    // 注意：autoTunnel 仍被 stop()/健康检查的重建竞态逻辑使用，这里只禁用「启动自动恢复」。
    if (settings.autoTunnel) settings.setAutoTunnel(false);
    return status();
  }

  function status() {
    return {
      running: !!child,
      url,
      mode,
      phase,
      error,
      metricsPort,
      health: child ? true : null,
      autoRestore: settings.autoTunnel,
      starting: !!startingPromise && !stopRequested,
      stopping: !!stoppingPromise,
    };
  }

  function dispose() {
    return stop();
  }

  return { start, stop, restore, status, health, dispose, get url() { return url; } };
}
