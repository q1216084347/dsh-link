// 一键启动：DSH Web + DSH Link 网关。
// DSH Web 每次启动都会生成新的启动 token，这里自动把它交给网关，
// 手机端只需要扫控制台二维码或输入网关显示的地址密码。

import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, copyFileSync, readFileSync, writeFileSync, appendFileSync, symlinkSync, lstatSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { dshHome } from '../src/core.js';
import { mergePatchEntries } from './merge-patch.mjs';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const tmp = join(root, '.cache', 'tmp');
mkdirSync(tmp, { recursive: true });
const logFile = join(tmp, 'start-all.log');
writeFileSync(logFile, `[dsh-link] start ${new Date().toISOString()}\n`);
function log(...args) {
  const line = args.join(' ');
  console.log(line);
  appendFileSync(logFile, line + '\n');
}
function logError(...args) {
  const line = args.join(' ');
  console.error(line);
  appendFileSync(logFile, line + '\n');
}

const dshCli = join(root, 'tools', 'node_modules', '@deepseek-ai', 'dsh', 'lib', 'bin.js');
if (!existsSync(dshCli)) {
  logError(`未找到 DSH CLI：${dshCli}\n请先在项目根目录执行 npm install。`);
  process.exit(1);
}

const env = {
  ...process.env,
  DSH_HOME: process.env.DSH_HOME || dshHome(),
  TMPDIR: tmp, TEMP: tmp, TMP: tmp,
};
const dshPort = Number(process.env.DSH_WEB_PORT || 3080);
const port = Number(process.env.DSH_LINK_PORT || 3082);
let shuttingDown = false;

// 让手机端看到和桌面端一致的自定义模型 / 专家 / 插件：
// web profile 默认只有 base + web-app，缺 desktop 里配置的自定义专家（如 agency-agents）。
// 这里在启动前把 desktop 的配置同步到 web profile，并复用它的依赖包（只读）。
// 不修改 desktop profile 的任何文件；会话/工作区数据本就在全局 ~/.dsh 共享。
function syncDesktopProfile(home) {
  const desktop = join(home, 'profiles', 'desktop');
  const web = join(home, 'profiles', 'web');
  if (!existsSync(join(desktop, 'cordis.patch.yml')) || !existsSync(web)) return;

  for (const file of ['package.json', 'cordis.patch.yml']) {
    const src = join(desktop, file);
    const dst = join(web, file);
    if (!existsSync(src)) continue;
    try {
      const sourceText = readFileSync(src, 'utf8');
      const currentText = existsSync(dst) ? readFileSync(dst, 'utf8') : null;
      // desktop 的专家/模型配置优先；web 独有的 patch 条目（如 welcomeNoticeVersion）保留。
      const merged = file === 'cordis.patch.yml' && currentText !== null
        ? mergePatchEntries(sourceText, currentText)
        : sourceText;
      if (currentText === merged) continue;
      if (file === 'cordis.patch.yml' && currentText !== null) {
        copyFileSync(dst, join(tmp, 'web-cordis.patch.backup.yml'));
      }
      writeFileSync(dst, merged);
      log(`[dsh-link] 已同步 desktop/${file} -> web/${file}`);
    } catch (e) {
      logError(`[dsh-link] 同步 ${file} 失败：${e.message}`);
    }
  }

  // 复用 desktop 已安装的插件包（软链），让 web 能加载 agency-agents 等 bundles
  const dnm = join(desktop, 'node_modules');
  const wnm = join(web, 'node_modules');
  if (existsSync(dnm) && !existsSync(wnm)) {
    try {
      symlinkSync(dnm, wnm, 'junction');
      log('[dsh-link] 已复用 desktop/node_modules（软链）');
    } catch (e) {
      logError(`[dsh-link] 复用依赖失败：${e.message}`);
    }
  }
}
syncDesktopProfile(env.DSH_HOME);

let gateway = null;
// Windows 下 child.kill() 只杀主进程，cloudflared 等孙进程会残留，必须杀整棵树。
function killTree(child) {
  if (!child || child.exitCode !== null) return;
  if (process.platform === 'win32') {
    spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
  } else {
    child.kill();
  }
}
const web = spawn(process.execPath, [
  dshCli, '--profile', 'web', '--no-open', '--host', '127.0.0.1', '--port', String(dshPort),
], { env, cwd: root, stdio: ['ignore', 'pipe', 'pipe'] });

function startGateway(token) {
  log('[dsh-link] 已取得 DSH Web token，正在启动网关…');
  gateway = spawn(process.execPath, [
    join(root, 'bin', 'dsh-link.mjs'),
    '--home', env.DSH_HOME,
    '--port', String(port),
    '--dsh-port', String(dshPort),
  ], { env: { ...env, DSH_LAUNCH_TOKEN: token }, cwd: root, stdio: 'inherit' });
  gateway.on('exit', (code, signal) => {
    clearTimeout(browserTimer);
    if (shuttingDown) return;
    logError(`[dsh-link] 网关意外退出 code=${code} signal=${signal || '-'}`);
    killTree(web);
    process.exit(code ?? 1);
  });
  openControlPanelWhenReady();
}

// 控制台自动打开由本进程负责，不再用 bat 里无法跟踪的后台 watcher（会变孤儿进程）。
let browserTimer = null;
function openControlPanelWhenReady() {
  const url = `http://127.0.0.1:${port}/dsh-link/admin`;
  const started = Date.now();
  const tick = async () => {
    clearTimeout(browserTimer);
    if (!gateway || gateway.exitCode !== null) return;
    try {
      const res = await fetch(`http://127.0.0.1:${port}/dsh-link/health`, { signal: AbortSignal.timeout(1000) });
      if (res.ok) {
        try {
          if (process.platform === 'win32') {
            spawn('cmd.exe', ['/c', 'start', '', url], { windowsHide: true, stdio: 'ignore' });
          } else {
            spawn('open', [url], { stdio: 'ignore' });
          }
        } catch { /* 打不开浏览器不影响服务 */ }
        return;
      }
    } catch { /* 还没就绪 */ }
    if (Date.now() - started > 120_000) {
      logError('[dsh-link] 网关 120 秒内未就绪，控制台未自动打开');
      return;
    }
    browserTimer = setTimeout(tick, 500);
  };
  browserTimer = setTimeout(tick, 400);
}

let stdoutBuffer = '';
const tokenTimer = setTimeout(() => {
  if (gateway) return;
  logError('[dsh-link] 等待 DSH Web token 超时（30 秒），请查看上方输出');
  killTree(web);
  process.exit(1);
}, 30_000);
tokenTimer.unref?.();

// 只解析以换行结束的完整行；残段 stdoutBuffer 留到下一个 chunk，
// 否则 token 恰好跨 chunk 时会把半截 token 交给网关，且永远不会纠正。
function tryStartGatewayFromLine(line) {
  if (!line || gateway) return false;
  const clean = String(line).replace(/\x1b\[[0-9;]*m/g, '');
  const match = clean.match(/[?&]token=([A-Za-z0-9_-]{8,128})(?=$|[\s&"')>])/);
  if (!match) return false;
  clearTimeout(tokenTimer);
  startGateway(match[1]);
  return true;
}

// DSH Web 会把一次性启动 token 打到 stdout；进程参数里没有它，但终端回滚/录屏仍可能留下，
// 因此显示前统一打码，解析仍用原始文本。
const TOKEN_IN_OUTPUT = /([?&]token=)[A-Za-z0-9_-]{8,128}/gi;
function redactTokens(text) {
  return String(text).replace(TOKEN_IN_OUTPUT, '$1[redacted]');
}
web.stdout.on('data', (chunk) => {
  const text = chunk.toString();
  process.stdout.write(redactTokens(text));
  if (gateway) return;
  stdoutBuffer += text;
  const lines = stdoutBuffer.split(/\r?\n/);
  stdoutBuffer = lines.pop() ?? '';
  for (const line of lines) {
    if (tryStartGatewayFromLine(line)) break;
  }
});
web.stderr.on('data', (chunk) => process.stderr.write(redactTokens(chunk.toString())));
web.on('exit', (code, signal) => {
  clearTimeout(tokenTimer);
  clearTimeout(browserTimer);
  // DSH 最后一行可能没有换行，进程退出时再解析一次残段。
  if (!gateway) tryStartGatewayFromLine(stdoutBuffer);
  if (shuttingDown) return;
  logError(`[dsh-link] DSH Web 意外退出 code=${code} signal=${signal || '-'}`);
  if (gateway) killTree(gateway);
  process.exit(code ?? 1);
});

const shutdown = () => {
  shuttingDown = true;
  clearTimeout(tokenTimer);
  clearTimeout(browserTimer);
  killTree(gateway);
  killTree(web);
  process.exit(0);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
