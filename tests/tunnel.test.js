import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';

import { createSettings } from '../src/core.js';
import { createTunnelManager } from '../src/tunnel.js';

const TMP_ROOT = join(process.cwd(), '.cache', 'tmp');
mkdirSync(TMP_ROOT, { recursive: true });
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function makeSettings() {
  const home = mkdtempSync(join(TMP_ROOT, 'dsh-link-tunnel-'));
  const settings = createSettings(home);
  // 指向任意已存在文件，resolveCloudflared 直接返回，真正的子进程由 spawnProcess 伪造。
  settings.setCloudflaredPath(join(process.cwd(), 'package.json'));
  return { home, settings };
}

function fakeChild(pid) {
  const child = new EventEmitter();
  child.pid = pid;
  child.killed = false;
  child.stdout = new EventEmitter();
  child.stderr = new EventEmitter();
  child.kill = () => {
    child.killed = true;
    setTimeout(() => child.emit('exit', 0), 10);
    return true;
  };
  return child;
}

test('tunnel start returns immediately and stop terminates the child for good', async () => {
  const { home, settings } = makeSettings();
  const child = fakeChild(4242);
  const manager = createTunnelManager({
    port: 13282, settings, spawnProcess: () => child, log: () => {}, onReady: () => {},
  });
  try {
    const startedAt = Date.now();
    const immediate = await manager.start({ mode: 'quick', wait: false });
    assert.ok(Date.now() - startedAt < 300, 'start must not block the console');
    assert.ok(['downloading', 'starting'].includes(immediate.phase));
    assert.equal(immediate.starting, true);

    await sleep(20);
    child.stdout.emit('data', Buffer.from('INFO https://fake-1234.trycloudflare.com'));
    await sleep(650);
    assert.equal(manager.status().phase, 'running');
    assert.match(manager.status().url, /trycloudflare\.com/);

    const stopped = await manager.stop();
    assert.equal(stopped.phase, 'idle');
    assert.equal(child.killed, true);
    await sleep(700);
    assert.equal(manager.status().phase, 'idle', 'an in-flight health check must not rebuild after stop');
  } finally {
    await manager.dispose();
    rmSync(home, { recursive: true, force: true });
  }
});

test('deferred stop answers immediately but still terminates the child', async () => {
  const { home, settings } = makeSettings();
  const child = fakeChild(4343);
  const manager = createTunnelManager({
    port: 13283, settings, spawnProcess: () => child, log: () => {}, onReady: () => {},
  });
  try {
    await manager.start({ mode: 'quick', wait: false });
    await sleep(20);
    child.stdout.emit('data', Buffer.from('INFO https://deferred-1234.trycloudflare.com'));
    await sleep(650);
    assert.equal(manager.status().phase, 'running');

    const startedAt = Date.now();
    const immediate = await manager.stop({ wait: false, delayMs: 150 });
    assert.ok(Date.now() - startedAt < 100, 'deferred stop must not block the RPC response');
    assert.equal(immediate.phase, 'stopping');
    assert.equal(immediate.stopping, true);
    assert.equal(child.killed, false, 'child must stay alive until the response is sent');

    await sleep(350);
    assert.equal(child.killed, true);
    assert.equal(manager.status().phase, 'idle');
  } finally {
    await manager.dispose();
    rmSync(home, { recursive: true, force: true });
  }
});

test('user stop during a health-check stop also disables auto tunnel', async () => {
  const { home, settings } = makeSettings();
  settings.setAutoTunnel(true);
  const child = fakeChild(4344);
  const originalKill = child.kill;
  child.kill = () => {
    child.killed = true;
    setTimeout(() => child.emit('exit', 0), 200); // 留出用户 stop 与重建 stop 重叠的窗口
    return true;
  };
  const manager = createTunnelManager({
    port: 13285, settings, spawnProcess: () => child, log: () => {}, onReady: () => {},
  });
  try {
    await manager.start({ mode: 'quick', wait: false });
    await sleep(20);
    child.stdout.emit('data', Buffer.from('INFO https://health-1234.trycloudflare.com'));
    await sleep(650);

    manager.stop({ keepAuto: true, wait: false });
    assert.equal(settings.autoTunnel, true, 'health-check rebuild must keep auto tunnel');
    const userStop = manager.stop({ wait: true });
    assert.equal(settings.autoTunnel, false, 'an overlapping user stop must cancel auto tunnel');
    await userStop;
    assert.equal(manager.status().phase, 'idle');
  } finally {
    await originalKill.call(child);
    await manager.dispose();
    rmSync(home, { recursive: true, force: true });
  }
});

test('restore keeps public access off by default even if autoTunnel was left on', async () => {
  const { home, settings } = makeSettings();
  settings.setAutoTunnel(true); // 模拟上次会话开启过公网，残留自动恢复标记
  let spawnCount = 0;
  let spawnedChild = null;
  const manager = createTunnelManager({
    port: 13284,
    settings,
    spawnProcess: () => {
      spawnCount += 1;
      spawnedChild = fakeChild(4444);
      return spawnedChild;
    },
    log: () => {},
    onReady: () => {},
  });
  try {
    const restored = await manager.restore();
    assert.equal(spawnCount, 0, 'startup restore must not launch cloudflared by default');
    assert.equal(restored.phase, 'idle');
    assert.equal(restored.autoRestore, false, 'stale autoTunnel flag should be cleared');

    // 显式开启仍然有效（默认关闭不等于禁用公网功能）。
    await manager.start({ mode: 'quick', wait: false });
    await sleep(20);
    spawnedChild.stdout.emit('data', Buffer.from('INFO https://explicit-1234.trycloudflare.com'));
    await sleep(650);
    assert.equal(manager.status().phase, 'running');
  } finally {
    await manager.dispose();
    rmSync(home, { recursive: true, force: true });
  }
});

test('start right after stop during startup is not silently dropped', async () => {
  const { home, settings } = makeSettings();
  let spawnCount = 0;
  const manager = createTunnelManager({
    port: 13286,
    settings,
    spawnProcess: () => { spawnCount += 1; return fakeChild(5253); },
    log: () => {},
    onReady: () => {},
  });
  try {
    await manager.start({ mode: 'quick', wait: false });
    await manager.stop({ wait: false });
    await manager.start({ mode: 'quick', wait: false });
    await sleep(700);
    assert.equal(spawnCount, 1, 'the second start must actually spawn a tunnel');
  } finally {
    await manager.dispose();
    rmSync(home, { recursive: true, force: true });
  }
});

test('stopping during startup cancels a pending tunnel start', async () => {
  const { home, settings } = makeSettings();
  let spawned = null;
  const manager = createTunnelManager({
    port: 13284,
    settings,
    spawnProcess: () => { spawned = fakeChild(5252); return spawned; },
    log: () => {},
    onReady: () => {},
  });
  try {
    const immediate = await manager.start({ mode: 'quick', wait: false });
    assert.equal(immediate.starting, true);
    await manager.stop();
    await sleep(700);
    assert.equal(manager.status().phase, 'idle');
    if (spawned) assert.equal(spawned.killed, true, 'late-started child should be terminated');
  } finally {
    await manager.dispose();
    rmSync(home, { recursive: true, force: true });
  }
});

test('named tunnel token travels by environment, never by process arguments', async () => {
  const { home, settings } = makeSettings();
  settings.setTunnelConfig({ mode: 'named', hostname: 'demo.example.com', token: 'secret-token-value' });
  const child = fakeChild(4444);
  let captured = null;
  const manager = createTunnelManager({
    port: 13284,
    settings,
    spawnProcess: (binary, args, options) => {
      captured = { binary, args, options };
      return child;
    },
    log: () => {},
    onReady: () => {},
  });
  try {
    await manager.start({ mode: 'named', wait: false });
    await sleep(20);
    assert.ok(captured, 'tunnel process must be started');
    assert.ok(!captured.args.includes('secret-token-value'));
    assert.ok(!captured.args.includes('--token'));
    assert.equal(captured.options.env.TUNNEL_TOKEN, 'secret-token-value');
  } finally {
    await manager.stop();
    await manager.dispose();
    rmSync(home, { recursive: true, force: true });
  }
});

test('cloudflare rate limit is reported with an actionable message', async () => {
  const { home, settings } = makeSettings();
  const child = fakeChild(4445);
  const manager = createTunnelManager({
    port: 13287, settings, spawnProcess: () => child, log: () => {}, onReady: () => {},
  });
  try {
    await manager.start({ mode: 'quick', wait: false });
    await sleep(20);
    // 模拟 cloudflared 真实输出：超长免责声明在前、429 在最后一行。
    // 展示文本从头部截断时，429 会被免责声明挤掉，必须仍识别出限流。
    const disclaimer = `Thank you for trying Cloudflare Tunnel. ${'x'.repeat(600)}`;
    child.stderr.emit('data', Buffer.from(
      `${disclaimer}\nRequesting new quick Tunnel on trycloudflare.com...\nquick tunnel provisioning failed with status 429`,
    ));
    child.emit('exit', 1);
    await sleep(50);
    assert.equal(manager.status().phase, 'failed');
    assert.match(manager.status().error, /限流.*429/);
    assert.match(manager.status().error, /命名隧道/);
  } finally {
    await manager.dispose();
    rmSync(home, { recursive: true, force: true });
  }
});
