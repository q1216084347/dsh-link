import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createHmac } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { discoverDesktopWeb, probeDesktopWebPort } from '../src/desktop-web.js';

// DSH Web 不同版本的认证提示文案：老版本是长句，新版本（如 0.2.2-rc.x）是
// "Connect to this Host"。发现逻辑【不应】依赖文案，否则 DSH 每次升级改文案
// 都会误判「桌面 DSH 离线」，上游回退到默认端口 3080 而报 ECONNREFUSED。
const AUTH_CHALLENGES = [
  'dsh web authentication required; reopen the URL printed by dsh web.',
  '<title>Connect to this Host</title><p>Connect to this Host to continue.</p>',
];

async function startMockDshWeb(port, secret, challenge, successHtml = '<!doctype html><title>DSH</title><div id="root">ok</div>') {
  const server = createServer((req, res) => {
    const cookie = String(req.headers.cookie || '');
    const value = (cookie.match(/dsh-auth-[^=]+=(v1\.[^;\s]+)/) || [])[1] || '';
    const parts = value.split('.');
    let valid = false;
    if (parts.length === 3) {
      try {
        const padded = parts[1].replace(/-/g, '+').replace(/_/g, '/');
        const body = JSON.parse(Buffer.from(padded, 'base64').toString('utf8'));
        const expectedSig = createHmac('sha256', secret).update(parts[1]).digest('base64url');
        valid = body.version === 1 && expectedSig === parts[2];
      } catch { /* ignore */ }
    }
    if (!valid) {
      res.writeHead(401, { 'content-type': 'text/html; charset=utf-8' });
      res.end(challenge);
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(successHtml);
  });
  await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));
  return server;
}

for (const [index, challenge] of AUTH_CHALLENGES.entries()) {
  test(`discoverDesktopWeb recognizes auth challenge variant ${index + 1}`, async () => {
    const port = 13510 + index;
    const secret = Buffer.alloc(32, 11 + index);
    const server = await startMockDshWeb(port, secret, challenge);
    try {
      const found = await discoverDesktopWeb({ secret, listPorts: async () => [port] });
      assert.ok(found, 'desktop web must be discovered');
      assert.equal(found.port, port);
      assert.equal(found.authority, `127.0.0.1:${port}`);
      assert.equal(found.verified, true);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });
}

test('discoverDesktopWeb still works when DSH ships a completely new auth wording', async () => {
  const port = 13520;
  const secret = Buffer.alloc(32, 42);
  const unknownChallenge = '<!doctype html><title>Approve this connection</title><p>Use your browser to continue.</p>';
  const server = await startMockDshWeb(port, secret, unknownChallenge);
  try {
    const found = await discoverDesktopWeb({ secret, listPorts: async () => [port] });
    assert.ok(found, 'unknown challenge text must not break discovery');
    assert.equal(found.port, port);
    assert.equal(found.verified, true);
    assert.equal(found.challenge, 'Approve this connection', 'challenge is kept for diagnosis only');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('discoverDesktopWeb accepts a different SPA mount point', async () => {
  const port = 13521;
  const secret = Buffer.alloc(32, 43);
  const page = '<!doctype html><html><head><title>DeepSeek Harness</title></head><body><div id="app">ok</div><script src="/a.js"></script></body></html>';
  const server = await startMockDshWeb(port, secret, 'whatever', page);
  try {
    const found = await discoverDesktopWeb({ secret, listPorts: async () => [port] });
    assert.ok(found, 'page structure changes must not break discovery');
    assert.equal(found.port, port);
    assert.equal(found.title, 'DeepSeek Harness');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('probeDesktopWebPort reports auth-rejected when the signature does not match', async () => {
  const port = 13522;
  const secret = Buffer.alloc(32, 44);
  const wrongSecret = Buffer.alloc(32, 45);
  const server = await startMockDshWeb(port, secret, 'Connect to this Host');
  try {
    const result = await probeDesktopWebPort(port, wrongSecret);
    assert.equal(result.verified, false, 'a port that rejects our signature must not be mistaken for DSH Web');
    assert.equal(result.reason, 'auth-rejected');
    assert.equal(result.bareStatus, 401);
    assert.equal(result.authedStatus, 401);

    const found = await discoverDesktopWeb({ secret: wrongSecret, listPorts: async () => [port] });
    assert.equal(found, null, 'discovery must not report a false positive with a wrong key');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('probeDesktopWebPort skips ports that do not require authentication', async () => {
  const server = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end('<!doctype html><div id="root">not dsh</div>');
  });
  await new Promise((resolve) => server.listen(13523, '127.0.0.1', resolve));
  try {
    const result = await probeDesktopWebPort(13523, Buffer.alloc(32, 46));
    assert.equal(result.verified, false);
    assert.equal(result.reason, 'not-auth-required');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

// 本机其它服务（WorkBuddy daemon / editor_sdk 等）也常返回 401，但内容是
// JSON 或纯文本，不是 DSH 的 HTML 认证页。它们绝不能被当成「疑似 DSH Web
// 但密钥被拒」，否则 discoverDesktopWeb 会打出误导性的「DSH 升级了认证协议」日志。
test('probeDesktopWebPort ignores non-HTML 401 endpoints from other local services', async () => {
  const cases = [
    { port: 13530, contentType: 'application/json', body: '{"error":"Unauthorized: invalid or missing token","ok":false}' },
    { port: 13531, contentType: 'text/plain', body: '' },
  ];
  const servers = [];
  for (const { port, contentType, body } of cases) {
    const server = createServer((_req, res) => {
      res.writeHead(401, { 'content-type': contentType });
      res.end(body);
    });
    await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));
    servers.push(server);
  }
  try {
    for (const { port } of cases) {
      const result = await probeDesktopWebPort(port, Buffer.alloc(32, 47));
      assert.equal(result.verified, false);
      assert.equal(result.bareStatus, 401);
      assert.equal(result.reason, 'non-dsh-challenge', 'non-HTML 401 must not be blamed on a DSH key mismatch');
    }
  } finally {
    for (const server of servers) await new Promise((resolve) => server.close(resolve));
  }
});

// DSH Web 在负载高时会偶发 ECONNRESET / 超时（实测 3 次里 1 次）。
// 探测必须对这类瞬态错误重试，否则网关状态会在 ready/false 间抖动，
// 并打出「未发现可用的桌面 DSH Web / upstream error ECONNRESET」。
test('probeDesktopWebPort retries a transient ECONNRESET instead of giving up', async () => {
  const port = 13932;
  const secret = Buffer.alloc(32, 48);
  let firstBare = true;
  const server = createServer((req, res) => {
    if (firstBare) {
      firstBare = false;
      req.socket.destroy(); // 模拟 DSH 忙时瞬时断开
      return;
    }
    const cookie = String(req.headers.cookie || '');
    const valid = cookie.includes('dsh-auth-');
    if (!valid) {
      res.writeHead(401, { 'content-type': 'text/html; charset=utf-8' });
      res.end('<!doctype html><title>Connect to this Host</title>');
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end('<!doctype html><title>DSH</title><div id="root">ok</div>');
  });
  await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));
  try {
    const result = await probeDesktopWebPort(port, secret, { timeoutMs: 1000, retries: 2 });
    assert.equal(result.verified, true, 'transient reset must be retried and still discover DSH Web');
    assert.equal(result.reason, 'verified');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

// 复现启动竞态：网关启动时拿到的是旧密钥，而 DSH 随后才把新密钥写进凭据文件。
// 发现逻辑必须重读凭据文件并用新密钥重试，否则会把瞬态误报成「认证协议升级」。
test('discoverDesktopWeb refreshes a stale secret from credentials before giving up', async () => {
  const tmpRoot = join(process.cwd(), '.cache', 'tmp');
  mkdirSync(tmpRoot, { recursive: true });
  const home = mkdtempSync(join(tmpRoot, 'dsh-web-rotate-'));
  const port = 13524;
  const staleSecret = Buffer.alloc(32, 50);
  const currentSecret = Buffer.alloc(32, 51);
  const credentials = join(home, '.credentials.yaml');
  writeFileSync(
    credentials,
    `client-connection/browser-session:\n    secret: ${currentSecret.toString('base64url')}\n`,
  );

  const server = createServer((req, res) => {
    const cookie = String(req.headers.cookie || '');
    const value = (cookie.match(/dsh-auth-[^=]+=(v1\.[^;\s]+)/) || [])[1] || '';
    const parts = value.split('.');
    let valid = false;
    if (parts.length === 3) {
      try {
        const padded = parts[1].replace(/-/g, '+').replace(/_/g, '/');
        const body = JSON.parse(Buffer.from(padded, 'base64').toString('utf8'));
        const expectedSig = createHmac('sha256', currentSecret).update(parts[1]).digest('base64url');
        valid = body.version === 1 && expectedSig === parts[2];
      } catch { /* ignore */ }
    }
    if (!valid) {
      res.writeHead(401, { 'content-type': 'text/html' });
      res.end('<title>Connect to this Host</title>');
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end('<!doctype html><div id="root">ok</div>');
  });
  await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));
  try {
    const found = await discoverDesktopWeb({ home, secret: staleSecret, listPorts: async () => [port] });
    assert.ok(found, 'must recover by re-reading credentials when the cached secret is stale');
    assert.equal(found.port, port);
    assert.equal(found.verified, true);
    assert.ok(found.secret.equals(currentSecret), 'must hand back the refreshed secret so the gateway caches it');
  } finally {
    await new Promise((resolve) => server.close(resolve));
    rmSync(home, { recursive: true, force: true });
  }
});
