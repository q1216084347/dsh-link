import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer, request as httpRequest } from 'node:http';
import { createConnection } from 'node:net';
import { networkInterfaces } from 'node:os';
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';

import { createSettings, classifyHost, classifySource, policyHost, checkAccess, sessionCookie, randomSessionKey } from '../src/core.js';
import { createDshLinkService, LINK_ENDPOINTS } from '../src/service.js';

// 所有测试临时目录都留在工作区，不写 C 盘。
const TMP_ROOT = join(process.cwd(), '.cache', 'tmp');
mkdirSync(TMP_ROOT, { recursive: true });
const testHome = (prefix) => mkdtempSync(join(TMP_ROOT, prefix));

function lanIp() {
  for (const list of Object.values(networkInterfaces())) {
    for (const n of list || []) if (n.family === 'IPv4' && !n.internal) return n.address;
  }
  return null;
}

function rawRequest(port, path, { host, headers = {}, method = 'GET', body, target = '127.0.0.1' } = {}) {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ hostname: target, port, path, method, headers: { ...headers, ...(host ? { host } : {}) } }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: () => Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

function mockDsh(port) {
  const server = createServer((req, res) => {
    if (req.url.startsWith('/api/ping')) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, host: req.headers.host, origin: req.headers.origin }));
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'content-security-policy': "default-src 'self'" });
    res.end('<!doctype html><html><head><title>DSH</title></head><body><div id="root">mock</div></body></html>');
  });
  return new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve(server)));
}

test('host/source classification is fail-closed', () => {
  assert.equal(classifyHost('192.168.1.10:3082'), 'lan');
  assert.equal(classifyHost('127.0.0.1:3082'), 'loopback');
  assert.equal(classifyHost('abc.trycloudflare.com'), 'public');
  assert.equal(classifySource('100.64.0.1'), 'lan');
  assert.equal(classifySource('8.8.8.8'), 'public');
  const req = { socket: { remoteAddress: '8.8.8.8' }, headers: { host: '127.0.0.1:3082' } };
  assert.equal(policyHost(req, '127.0.0.1:3082'), '8.8.8.8');
});

test('gateway proxies DSH web and enforces PIN auth', async () => {
  const home = testHome('dsh-link-test-');
  const dshPort = 13080;
  const port = 13082;
  const mock = await mockDsh(dshPort);
  const settings = createSettings(home);
  settings.setLanAuthEnabled(true);
  const pin = settings.getLanPin();
  const sessionKey = randomSessionKey();
  const service = createDshLinkService({ home, port, dshPort, settings, sessionKey, host: '127.0.0.1', log: () => {} });
  await service.start();
  try {
    const health = await fetch(`http://127.0.0.1:${port}/dsh-link/health`);
    assert.equal(health.status, 200);
    assert.equal(health.headers.get('access-control-allow-origin'), '*');

    const lanHost = `192.168.1.8:${port}`;
    const login = await rawRequest(port, '/', { host: lanHost });
    assert.equal(login.status, 401);
    assert.match(login.text(), /访问密码/);

    const authed = await rawRequest(port, `/?token=${pin}`, { host: lanHost });
    assert.equal(authed.status, 200);
    const html = authed.text();
    assert.match(html, /dsh-link-compat/);
    assert.match(html, /dsh-link-style/);
    assert.match(html, /dsh-link-splash/, 'mobile injection should cover DSH Web first-paint white screen');
    assert.match(html, /data-dsh-link-quiet/, 'mobile injection should hide synthetic interrupted-turn notices');
    assert.match(html, /<title>DSH<\/title>/);
    const setCookie = Array.isArray(authed.headers['set-cookie']) ? authed.headers['set-cookie'][0] : authed.headers['set-cookie'];
    assert.ok(setCookie && setCookie.includes('dsh_link_session'));

    const api = await rawRequest(port, '/api/ping', { host: lanHost, headers: { cookie: setCookie.split(';')[0] } });
    assert.equal(api.status, 200);
    const payload = JSON.parse(api.text());
    assert.equal(payload.host, `127.0.0.1:${dshPort}`);
    assert.equal(payload.origin, `http://127.0.0.1:${dshPort}`);

    const pwa = await rawRequest(port, '/app/');
    assert.equal(pwa.status, 200);
    assert.match(pwa.text(), /实时连接|DSH Link/);
    assert.match(pwa.text(), /数据是实时同步的吗/);

    const upstream = await rawRequest(port, '/dsh-link/upstream');
    assert.equal(upstream.status, 200);
    assert.equal(JSON.parse(upstream.text()).ok, true);

    const admin = await rawRequest(port, '/dsh-link/admin');
    const adminHtml = admin.text();
    assert.equal(admin.status, 200);
    assert.match(adminHtml, /数据是怎么同步的/);
    assert.match(adminHtml, /桌面 DSH 在线/);
    assert.doesNotMatch(adminHtml, /\?token=/, 'pairing links must not leak the PIN');

    const status = await service.rpcHandler(LINK_ENDPOINTS.status);
    assert.equal(status.ok, true);
    assert.equal(status.value.lanPin, pin);
    assert.ok(status.value.lanUrl, 'expected a LAN URL');
    assert.doesNotMatch(status.value.lanUrl, /token=/, 'LAN URL must not contain the PIN');
  } finally {
    await service.dispose();
    mock.close();
    rmSync(home, { recursive: true, force: true });
  }
});

test('LAN-disabled gateway hides local APIs from LAN but keeps loopback/tunnel healthy', async () => {
  const home = testHome('dsh-link-test-');
  const dshPort = 13088;
  const port = 13090;
  const mock = await mockDsh(dshPort);
  const settings = createSettings(home);
  settings.setLanEnabled(false);
  const service = createDshLinkService({ home, port, dshPort, settings, sessionKey: randomSessionKey(), host: '127.0.0.1', log: () => {} });
  await service.start();
  try {
    const loopback = await rawRequest(port, '/dsh-link/health');
    assert.equal(loopback.status, 200, 'loopback health must stay available for quick start');

    const lanHost = `192.168.1.8:${port}`;
    for (const path of ['/dsh-link/health', '/dsh-link/upstream']) {
      const res = await rawRequest(port, path, { host: lanHost });
      assert.equal(res.status, 403, `${path} must be blocked for LAN when LAN is disabled`);
    }

    // 管理入口必须保留，否则手机关闭局域网后就再也打不开设置页。
    const admin = await rawRequest(port, '/dsh-link/admin', { host: lanHost });
    assert.equal(admin.status, 401);
    assert.match(admin.text(), /访问密码/);
    const status = await rawRequest(port, '/dsh-link/status', { host: lanHost });
    assert.equal(status.status, 401, 'status still requires a PIN from LAN');
    const pin = settings.getLanPin();
    const login = await rawRequest(port, '/dsh-link-login', {
      host: lanHost,
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: `token=${encodeURIComponent(pin)}&next=%2Fdsh-link%2Fadmin`,
    });
    assert.equal(login.status, 302, 'PIN login must work even when LAN is disabled');
    assert.equal(login.headers.location, '/dsh-link/admin');
    const cookie = (Array.isArray(login.headers['set-cookie']) ? login.headers['set-cookie'][0] : login.headers['set-cookie']).split(';')[0];
    const authedAdmin = await rawRequest(port, '/dsh-link/admin', { host: lanHost, headers: { cookie } });
    assert.equal(authedAdmin.status, 200);
    assert.match(authedAdmin.text(), /开启局域网/);

    const tunnel = await rawRequest(port, '/dsh-link/health', { host: 'demo.trycloudflare.com' });
    assert.equal(tunnel.status, 200, 'tunnel health must not be affected by LAN switch');
    const pwa = await rawRequest(port, '/app/');
    assert.equal(pwa.status, 200, 'PWA shell stays reachable for pairing');
  } finally {
    await service.dispose();
    mock.close();
    rmSync(home, { recursive: true, force: true });
  }
});

test('LAN token keeps upstream auth cookie and relaxes its SameSite for WebView navigation', async () => {
  const home = testHome('dsh-link-test-');
  const dshPort = 13084;
  const port = 13086;
  const mock = createServer((req, res) => {
    if (/dsh-auth-Test=ok/.test(req.headers.cookie || '')) {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<!doctype html><title>DSH</title><div id="root">ok</div>');
      return;
    }
    res.writeHead(303, {
      location: './',
      'set-cookie': 'dsh-auth-Test=ok; Path=/; HttpOnly; SameSite=Strict',
    });
    res.end();
  });
  await new Promise((resolve) => mock.listen(dshPort, '127.0.0.1', resolve));

  const settings = createSettings(home);
  settings.setLanAuthEnabled(true);
  const pin = settings.getLanPin();
  const service = createDshLinkService({
    home, port, dshPort, settings, sessionKey: randomSessionKey(),
    host: '127.0.0.1', log: () => {},
  });
  await service.start();
  try {
    const lanHost = `192.168.1.9:${port}`;
    const res = await rawRequest(port, `/?token=${pin}`, { host: lanHost });
    assert.equal(res.status, 303);
    const cookies = res.headers['set-cookie'];
    assert.ok(Array.isArray(cookies), 'expected both gateway and upstream cookies');
    assert.ok(cookies.some((c) => c.startsWith('dsh_link_session=')), 'gateway session cookie missing');
    const auth = cookies.find((c) => c.startsWith('dsh-auth-Test='));
    assert.ok(auth, 'upstream DSH auth cookie was overwritten');
    assert.match(auth, /SameSite=Lax/i);
  } finally {
    await service.dispose();
    mock.close();
    rmSync(home, { recursive: true, force: true });
  }
});

test('access check accepts URL token and rejects wrong one', () => {
  const home = testHome('dsh-link-test-');
  const settings = createSettings(home);
  const pin = settings.getLanPin();
  const req = { url: `/?token=${pin}`, headers: { host: '192.168.1.8:3082' }, socket: { remoteAddress: '192.168.1.8' } };
  const ok = checkAccess(req, { host: '192.168.1.8:3082', sessionKey: 'k', settings });
  assert.equal(ok.ok, true);
  const badReq = { ...req, url: '/?token=00000000' };
  const bad = checkAccess(badReq, { host: '192.168.1.8:3082', sessionKey: 'k', settings });
  assert.equal(bad.ok, false);
  rmSync(home, { recursive: true, force: true });
});

test('session survives a public PIN rotation from tunnel startup', () => {
  const home = testHome('dsh-link-session-');
  const settings = createSettings(home);
  const sessionKey = randomSessionKey();
  const oldPin = settings.getPublicPin();
  const cookie = sessionCookie(oldPin, sessionKey, 'public');
  const rotated = settings.rotatePublicPin();
  assert.notEqual(rotated, oldPin, 'precondition: rotation changed the PIN');
  const req = {
    url: '/dsh-link/rpc',
    headers: { host: 'tunnel-1234.trycloudflare.com', cookie: cookie.split(';')[0] },
  };
  const access = checkAccess(req, { host: 'tunnel-1234.trycloudflare.com', sessionKey, settings });
  assert.equal(access.ok, true, 'an already logged-in console must not be logged out by PIN rotation');
  rmSync(home, { recursive: true, force: true });
});

test('admin console hides credentials and QR until each connection is enabled', async () => {
  const home = testHome('dsh-link-hidden-');
  const port = 13200;
  const dshPort = 13201;
  const mock = await mockDsh(dshPort);
  const settings = createSettings(home);
  settings.setLanEnabled(false);
  settings.setPin('lan', 'LANOFF123');
  settings.setPin('public', 'PUBOFF123');
  const service = createDshLinkService({
    home, port, dshPort, settings,
    sessionKey: randomSessionKey(), host: '127.0.0.1', log: () => {},
  });
  await service.start();
  try {
    const page = await rawRequest(port, '/dsh-link/admin');
    const html = page.text();
    assert.equal(page.status, 200);
    assert.match(html, /局域网未开启/);
    assert.match(html, /公网未开启/);
    assert.doesNotMatch(html, /LANOFF123/);
    assert.doesNotMatch(html, /PUBOFF123/);
    assert.doesNotMatch(html, /data:image\/png/);
    assert.doesNotMatch(html, /复制地址/);

    await service.rpcHandler(LINK_ENDPOINTS.lanSetEnabled, { on: true });
    const enabled = (await rawRequest(port, '/dsh-link/admin')).text();
    assert.match(enabled, /LANOFF123/);
    assert.match(enabled, /复制地址/);
    assert.doesNotMatch(enabled, /PUBOFF123/);
  } finally {
    await service.dispose();
    await new Promise((resolve) => mock.close(resolve));
    rmSync(home, { recursive: true, force: true });
  }
});

test('admin console needs a PIN from LAN hosts and login can return to it', async () => {
  const home = testHome('dsh-link-admin-');
  const port = 13100;
  const settings = createSettings(home);
  settings.setLanAuthEnabled(true);
  const pin = settings.getLanPin();
  const service = createDshLinkService({
    home, port, dshPort: 13101, settings,
    sessionKey: randomSessionKey(), host: '127.0.0.1', log: () => {},
  });
  await service.start();
  try {
    const lanHost = `192.168.1.7:${port}`;
    const guarded = await rawRequest(port, '/dsh-link/admin', { host: lanHost });
    assert.equal(guarded.status, 401);
    assert.match(guarded.text(), /name="next" value="\/dsh-link\/admin"/);

    const login = await rawRequest(port, '/dsh-link-login', {
      host: lanHost,
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: `token=${pin}&next=%2Fdsh-link%2Fadmin`,
    });
    assert.equal(login.status, 302);
    assert.equal(login.headers.location, '/dsh-link/admin');
    const cookies = Array.isArray(login.headers['set-cookie']) ? login.headers['set-cookie'] : [login.headers['set-cookie']];
    assert.ok(cookies.some((c) => c && c.includes('dsh_link_session=')));
  } finally {
    await service.dispose();
    rmSync(home, { recursive: true, force: true });
  }
});

test('management routes never trust a spoofed Host header', async () => {
  const ip = lanIp();
  if (!ip) return; // 无局域网网卡的 CI 环境跳过
  const home = testHome('dsh-link-spoof-');
  const dshPort = 13100;
  const port = 13102;
  const mock = await mockDsh(dshPort);
  const settings = createSettings(home);
  settings.setLanAuthEnabled(true);
  const service = createDshLinkService({ home, port, dshPort, settings, sessionKey: randomSessionKey(), host: '0.0.0.0', log: () => {} });
  await service.start();
  try {
    const spoof = { host: `127.0.0.1:${port}`, target: ip };
    for (const path of ['/dsh-link/status', '/dsh-link/admin']) {
      const res = await rawRequest(port, path, spoof);
      assert.equal(res.status, 401, `${path} must reject a spoofed loopback Host`);
    }
    const rpc = await rawRequest(port, '/dsh-link/rpc', {
      ...spoof,
      method: 'POST',
      body: JSON.stringify({ rpcId: '1', method: LINK_ENDPOINTS.status, payload: {} }),
    });
    assert.equal(rpc.status, 401, 'RPC must reject a spoofed loopback Host');
  } finally {
    await service.dispose();
    mock.close();
    rmSync(home, { recursive: true, force: true });
  }
});

test('management routes rate-limit ?token= guessing just like the login form', async () => {
  const ip = lanIp();
  if (!ip) return;
  const home = testHome('dsh-link-management-limit-');
  const dshPort = 13108;
  const port = 13110;
  const mock = await mockDsh(dshPort);
  const settings = createSettings(home);
  settings.setLanAuthEnabled(true);
  const service = createDshLinkService({ home, port, dshPort, settings, sessionKey: randomSessionKey(), host: '0.0.0.0', log: () => {} });
  await service.start();
  try {
    const opts = { host: `${ip}:${port}`, target: ip };
    let last = null;
    for (let i = 0; i < 6; i += 1) {
      last = await rawRequest(port, '/dsh-link/status?token=00000000', opts);
    }
    assert.equal(last.status, 429, 'repeated wrong ?token= on status must be rate-limited');
    const admin = await rawRequest(port, '/dsh-link/admin?token=00000000', opts);
    assert.equal(admin.status, 429, 'the same lock must cover admin');
    const rpc = await rawRequest(port, '/dsh-link/rpc?token=00000000', {
      ...opts, method: 'POST', body: JSON.stringify({ rpcId: '1', method: LINK_ENDPOINTS.status, payload: {} }),
    });
    assert.equal(rpc.status, 429, 'the same lock must cover RPC');
  } finally {
    await service.dispose();
    mock.close();
    rmSync(home, { recursive: true, force: true });
  }
});

test('WebSocket upgrades are blocked while LAN access is disabled', async () => {
  const ip = lanIp();
  if (!ip) return;
  const home = testHome('dsh-link-ws-lan-');
  const dshPort = 13104;
  const port = 13106;
  const mock = await mockDsh(dshPort);
  const settings = createSettings(home);
  settings.setLanEnabled(false);
  settings.setLanAuthEnabled(false);
  const service = createDshLinkService({ home, port, dshPort, settings, sessionKey: randomSessionKey(), host: '0.0.0.0', log: () => {} });
  await service.start();
  const handshake = () => new Promise((resolve, reject) => {
    const socket = createConnection({ host: ip, port });
    let data = '';
    const timer = setTimeout(() => { socket.destroy(); reject(new Error('handshake timeout')); }, 3000);
    socket.on('connect', () => socket.write(
      `GET / HTTP/1.1\r\nHost: ${ip}:${port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n`
      + 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n',
    ));
    socket.on('data', (chunk) => {
      data += chunk.toString();
      if (data.includes('\r\n\r\n')) { clearTimeout(timer); socket.destroy(); resolve(data); }
    });
    socket.on('error', (err) => { clearTimeout(timer); reject(err); });
  });
  try {
    assert.match(await handshake(), /^HTTP\/1\.1 403\b/, 'LAN switch must apply to WebSocket as well');
  } finally {
    await service.dispose();
    mock.close();
    rmSync(home, { recursive: true, force: true });
  }
});

test('tunnel hostname is validated before it can reach admin HTML or cloudflared', () => {
  const home = testHome('dsh-link-hostname-');
  try {
    const settings = createSettings(home);
    assert.throws(() => settings.setTunnelConfig({ mode: 'named', hostname: 'x"><img src=x onerror=alert(1)>.com' }), /域名格式/);
    assert.equal(settings.setTunnelConfig({ mode: 'named', hostname: ' Demo.Example.COM ' }).hostname, 'demo.example.com');
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test('desktop direct mode signs upstream DSH cookie and follows live process port', async () => {
  const home = testHome('dsh-link-desktop-');
  const desktopPort = 13210;
  const port = 13212;
  const secret = Buffer.alloc(32, 7);
  const mock = createServer((req, res) => {
    const cookie = String(req.headers.cookie || '');
    if (!/dsh-auth-/.test(cookie)) {
      res.writeHead(401, { 'content-type': 'text/plain' });
      res.end('dsh web authentication required; reopen the URL printed by dsh web.');
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(`<!doctype html><title>DSH</title><div id="root">${req.headers.host}</div>`);
  });
  await new Promise((resolve) => mock.listen(desktopPort, '127.0.0.1', resolve));
  const settings = createSettings(home);
  settings.setLanAuthEnabled(false);
  let currentPort = desktopPort;
  const service = createDshLinkService({
    home, port, dshPort: 13080, settings, sessionKey: randomSessionKey(), host: '127.0.0.1', log: () => {},
    desktop: true,
    desktopResolver: async () => ({ port: currentPort, authority: `127.0.0.1:${currentPort}`, secret }),
  });
  await service.start();
  try {
    const status = await service.rpcHandler(LINK_ENDPOINTS.status);
    assert.equal(status.value.dshMode, 'desktop');
    assert.equal(status.value.dshPort, desktopPort);
    assert.equal(status.value.desktopReady, true);

    const authed = await rawRequest(port, '/');
    assert.equal(authed.status, 200);
    assert.match(authed.text(), /127\.0\.0\.1:13210/);
    assert.match(authed.text(), /dsh-link-compat/);

    const upstream = await rawRequest(port, '/dsh-link/upstream');
    assert.equal(upstream.status, 200);
    assert.equal(JSON.parse(upstream.text()).mode, 'desktop');

    // 模拟桌面 DSH 重启换了端口：下一次请求应跟随新端口。
    const movedPort = desktopPort + 1;
    const moved = createServer((req, res) => {
      const cookie = String(req.headers.cookie || '');
      if (!/dsh-auth-/.test(cookie)) {
        res.writeHead(401); res.end('dsh web authentication required'); return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<!doctype html><title>DSH</title><div id="root">moved</div>');
    });
    await new Promise((resolve) => moved.listen(movedPort, '127.0.0.1', resolve));
    try {
      currentPort = movedPort;
      await service.refreshDesktop();
      const followed = await rawRequest(port, '/');
      assert.equal(followed.status, 200);
      assert.match(followed.text(), /moved/);
    } finally {
      moved.close();
    }
  } finally {
    await service.dispose();
    mock.close();
    rmSync(home, { recursive: true, force: true });
  }
});
