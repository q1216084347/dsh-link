// 桌面直连启动：只启动网关，上游指向桌面 DSH 进程自身的 Web 服务。
// 桌面 DSH（DeepSeek Harness）需要已经在运行；网关自动发现它的随机 Web 端口，
// 并用 DSH home 中持久化的会话密钥签发合法 cookie。会话与桌面界面同进程，
// 正在进行中的对话也能实时跟随。

import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, appendFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { dshHome } from '../src/core.js';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const tmp = join(root, '.cache', 'tmp');
mkdirSync(tmp, { recursive: true });
const logFile = join(tmp, 'start-desktop.log');
writeFileSync(logFile, `[dsh-link] desktop start ${new Date().toISOString()}\n`);
function log(...args) {
  const line = args.join(' ');
  console.log(line);
  appendFileSync(logFile, line + '\n');
}

const port = Number(process.env.DSH_LINK_PORT || 3082);
const home = process.env.DSH_HOME || dshHome();
const env = { ...process.env, DSH_HOME: home, TMPDIR: tmp, TEMP: tmp, TMP: tmp };

log(`[dsh-link] 桌面直连模式：等待桌面 DSH 就绪…（DSH_HOME=${home}）`);

const gateway = spawn(process.execPath, [
  join(root, 'bin', 'dsh-link.mjs'),
  '--home', home,
  '--port', String(port),
  '--desktop',
], { env, cwd: root, stdio: 'inherit' });

let shuttingDown = false;
gateway.on('exit', (code, signal) => {
  if (shuttingDown) return;
  log(`[dsh-link] 网关退出 code=${code} signal=${signal || '-'}`);
  process.exit(code ?? 1);
});

// 控制台自动打开
let browserTimer = null;
const started = Date.now();
const tick = async () => {
  clearTimeout(browserTimer);
  if (gateway.exitCode !== null) return;
  try {
    const res = await fetch(`http://127.0.0.1:${port}/dsh-link/health`, { signal: AbortSignal.timeout(1000) });
    if (res.ok) {
      const url = `http://127.0.0.1:${port}/dsh-link/admin`;
      try {
        if (process.platform === 'win32') spawn('cmd.exe', ['/c', 'start', '', url], { windowsHide: true, stdio: 'ignore' });
        else spawn('open', [url], { stdio: 'ignore' });
      } catch { /* 打不开浏览器不影响服务 */ }
      return;
    }
  } catch { /* 还没就绪 */ }
  if (Date.now() - started > 60_000) return;
  browserTimer = setTimeout(tick, 500);
};
browserTimer = setTimeout(tick, 400);

const shutdown = () => {
  shuttingDown = true;
  clearTimeout(browserTimer);
  gateway.kill();
  process.exit(0);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
