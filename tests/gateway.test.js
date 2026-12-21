import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer, request as httpRequest } from 'node:http';
import { createHmac } from 'node:crypto';
import { createConnection } from 'node:net';
import { networkInterfaces } from 'node:os';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';

import { createSettings, classifyHost, classifySource, policyHost, checkAccess, checkPin, createRateLimiter, sessionCookie, randomSessionKey, newPin, PIN_RE } from '../src/core.js';
import { createDshLinkService as createServiceRaw, LINK_ENDPOINTS } from '../src/service.js';

// 测试默认保持密码稳定、避免攻击自动停服干扰；需要验证新行为时显式覆盖。
function createDshLinkService(opts) {
  return createServiceRaw({ rotateOnStart: false, securityAutoStop: false, ...opts });
}

// 所有测试临时目录都留在工作区，不写 C 盘。
const TMP_ROOT = join(process.cwd(), '.cache', 'tmp');
mkdirSync(TMP_ROOT, { recursive: true });
const testHome = (prefix) => mkdtempSync(join(TMP_ROOT, prefix));

// 控制台用 HTML 实体转义显示密码；随机密码可能含 & < > 等字符，断言前先解码。
const htmlDecode = (text) => String(text).replace(/&(amp|lt|gt|quot|#39);/g, (_, name) => ({
  amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'",
})[name]);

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
  // LAN 源伪称公网隧道域名时，必须按真实 LAN 源处理，不能绕过局域网开关。
  const spoof = { socket: { remoteAddress: '192.168.1.23' }, headers: { host: 'demo.trycloudflare.com' } };
  assert.equal(policyHost(spoof, 'demo.trycloudflare.com'), '192.168.1.23');
  assert.equal(classifyHost(policyHost(spoof, 'demo.trycloudflare.com')), 'lan');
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
    assert.equal(health.headers.get('access-control-allow-origin'), null, 'no wildcard CORS');
    const appProbe = await fetch(`http://127.0.0.1:${port}/dsh-link/health`, { headers: { origin: 'null' } });
    assert.equal(appProbe.headers.get('access-control-allow-origin'), 'null', 'APK file origin must be allowed');
    const evilProbe = await fetch(`http://127.0.0.1:${port}/dsh-link/health`, { headers: { origin: 'https://evil.example' } });
    assert.equal(evilProbe.headers.get('access-control-allow-origin'), null, 'unknown origin must be blocked');

    const lanHost = `192.168.1.8:${port}`;
    const login = await rawRequest(port, '/', { host: lanHost });
    assert.equal(login.status, 401);
    assert.match(login.text(), /访问密码/);

    const authed = await rawRequest(port, `/?token=${encodeURIComponent(pin)}`, { host: lanHost });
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

    // 只有配置过的隧道域名才被当作公网入口；LAN 开关不应影响它。
    settings.setTunnelConfig({ mode: 'named', hostname: 'demo.example.com' });
    const tunnel = await rawRequest(port, '/dsh-link/health', { host: 'demo.example.com' });
    assert.equal(tunnel.status, 200, 'tunnel health must not be affected by LAN switch');
    const unknown = await rawRequest(port, '/dsh-link/health', { host: 'random.trycloudflare.com' });
    assert.equal(unknown.status, 403, 'unconfigured public hosts must be rejected');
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
    const res = await rawRequest(port, `/?token=${encodeURIComponent(pin)}`, { host: lanHost });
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
  const req = { url: `/?token=${encodeURIComponent(pin)}`, headers: { host: '192.168.1.8:3082' }, socket: { remoteAddress: '192.168.1.8' } };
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
  const lanPin = settings.getLanPin();
  const publicPin = settings.getPublicPin();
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
    assert.ok(!htmlDecode(html).includes(lanPin));
    assert.ok(!htmlDecode(html).includes(publicPin));
    assert.doesNotMatch(html, /data:image\/png/);
    assert.doesNotMatch(html, /复制地址/);

    await service.rpcHandler(LINK_ENDPOINTS.lanSetEnabled, { on: true });
    const enabled = htmlDecode((await rawRequest(port, '/dsh-link/admin')).text());
    assert.ok(enabled.includes(lanPin));
    assert.match(enabled, /复制地址/);
    assert.ok(!enabled.includes(publicPin));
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
      body: `token=${encodeURIComponent(pin)}&next=%2Fdsh-link%2Fadmin`,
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
    // 探测接口不应泄露上游端口或同步模式。
    assert.deepEqual(Object.keys(JSON.parse(upstream.text())).sort(), ['ok']);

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

test('generated PIN uses mixed case, digits and symbols; tunnel rotation keeps sessions', () => {
  const home = testHome('dsh-link-pin-');
  const settings = createSettings(home);
  const sessionKey = randomSessionKey();
  const host = 'demo.example.com';
  const pin = settings.getPublicPin();
  assert.equal(pin.length, 20);
  assert.ok(PIN_RE.test(pin));
  assert.match(pin, /[A-Z]/);
  assert.match(pin, /[a-z]/);
  assert.match(pin, /[0-9]/);
  assert.match(pin, /[!@#$%^&*_\-+=.]/);
  assert.equal(checkPin(pin, { host, settings }), true);
  assert.equal(checkPin(`${pin}x`, { host, settings }), false);

  const epoch = settings.getCredentialEpoch('public');
  const oldCookie = sessionCookie(pin, sessionKey, 'public', epoch).split(';')[0];
  // 隧道自动轮换不能把已登录控制台踢下线。
  const rotated = settings.rotatePublicPin();
  assert.notEqual(rotated, pin);
  assert.equal(settings.getCredentialEpoch('public'), epoch);
  assert.equal(checkAccess({ url: '/', headers: { host, cookie: oldCookie } }, { host, sessionKey, settings }).ok, true);
  rmSync(home, { recursive: true, force: true });
});

test('every start rotates both PINs and manual password endpoints are gone', async () => {
  const home = testHome('dsh-link-autopin-');
  const settings = createSettings(home);
  const before = { lan: settings.getLanPin(), public: settings.getPublicPin() };
  const service = createDshLinkService({
    home, port: 13320, dshPort: 13321, settings,
    sessionKey: randomSessionKey(), host: '127.0.0.1', log: () => {},
    rotateOnStart: true,
  });
  await service.start();
  try {
    const status = await service.rpcHandler(LINK_ENDPOINTS.status);
    assert.notEqual(status.value.lanPin, before.lan);
    assert.notEqual(status.value.publicPin, before.public);
    assert.match(status.value.lanPin, /[!@#$%^&*_\-+=.]/);
    assert.match(status.value.publicPin, /[!@#$%^&*_\-+=.]/);
    for (const endpoint of ['pin.set', 'pin.generate', 'pin.lanRefresh']) {
      const res = await service.rpcHandler(endpoint, { which: 'public', value: 'whatever1', on: true });
      assert.equal(res.ok, false, `${endpoint} must be removed`);
    }
    const admin = await rawRequest(13320, '/dsh-link/admin');
    const html = admin.text();
    assert.ok(!html.includes('customPin'));
    assert.ok(!html.includes('pin.set'));
    assert.match(html, /系统每次启动时自动生成/);
  } finally {
    await service.dispose();
    rmSync(home, { recursive: true, force: true });
  }
});

test('pairing verifies the PIN before saving; upstream never sees it and CSP stays enforced', async () => {
  const home = testHome('dsh-link-verify-');
  const port = 13300;
  const dshPort = 13301;
  const upstreamUrls = [];
  const mock = createServer((req, res) => {
    upstreamUrls.push(req.url);
    res.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      'content-security-policy': "default-src 'self'; script-src 'self'",
      'x-frame-options': 'SAMEORIGIN',
    });
    res.end('<!doctype html><html><head></head><body>mock</body></html>');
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
    const lanHost = `192.168.1.20:${port}`;
    const form = (token, origin = 'null') => ({
      host: lanHost,
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', origin },
      body: `token=${encodeURIComponent(token)}`,
    });
    const wrong = await rawRequest(port, '/dsh-link/verify', form(`${pin}x`));
    assert.equal(wrong.status, 401);
    assert.equal(JSON.parse(wrong.text()).ok, false);
    const correct = await rawRequest(port, '/dsh-link/verify', form(pin));
    assert.equal(correct.status, 200);
    assert.equal(JSON.parse(correct.text()).ok, true);
    assert.equal(correct.headers['access-control-allow-origin'], 'null');
    const evil = await rawRequest(port, '/dsh-link/verify', form(pin, 'https://evil.example'));
    assert.equal(evil.headers['access-control-allow-origin'], undefined);

    const authed = await rawRequest(port, `/?token=${encodeURIComponent(pin)}&from=phone`, { host: lanHost });
    assert.equal(authed.status, 200);
    assert.ok(upstreamUrls.length > 0);
    assert.ok(upstreamUrls.every((url) => !/([?&])token=/.test(url)), `PIN leaked upstream: ${upstreamUrls.join(',')}`);
    const csp = String(authed.headers['content-security-policy'] || '');
    assert.match(csp, /script-src[^;]*'nonce-[^']+'/, 'CSP must be relaxed with a nonce, not deleted');
    assert.match(authed.text(), /<script nonce="[^"]+" data-dsh-link-compat/);
    assert.equal(authed.headers['x-frame-options'], 'SAMEORIGIN', 'XFO should be preserved');
  } finally {
    await service.dispose();
    mock.close();
    rmSync(home, { recursive: true, force: true });
  }
});

test('WebSocket handshake guesses are rate-limited like the login form', async () => {
  const ip = lanIp();
  if (!ip) return;
  const home = testHome('dsh-link-ws-limit-');
  const port = 13310;
  const settings = createSettings(home);
  settings.setLanAuthEnabled(true);
  const service = createDshLinkService({
    home, port, dshPort: 13311, settings,
    sessionKey: randomSessionKey(), host: '0.0.0.0', log: () => {},
  });
  await service.start();
  const handshake = (path) => new Promise((resolve, reject) => {
    const socket = createConnection({ host: ip, port });
    let data = '';
    const timer = setTimeout(() => { socket.destroy(); reject(new Error('handshake timeout')); }, 3000);
    socket.on('connect', () => socket.write(
      `GET ${path} HTTP/1.1\r\nHost: ${ip}:${port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n`
      + 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n',
    ));
    socket.on('data', (chunk) => {
      data += chunk.toString();
      if (data.includes('\r\n\r\n')) { clearTimeout(timer); socket.destroy(); resolve(data); }
    });
    socket.on('error', (err) => { clearTimeout(timer); reject(err); });
  });
  try {
    let last = '';
    for (let i = 0; i < 6; i += 1) last = await handshake('/?token=wrong1234567');
    assert.match(last, /^HTTP\/1\.1 429\b/, 'repeated bad WS tokens must be locked out');
  } finally {
    await service.dispose();
    rmSync(home, { recursive: true, force: true });
  }
});

test('LAN guesses only ban the source IP; gateway stays online', async () => {
  const ip = lanIp();
  if (!ip) return;
  const home = testHome('dsh-link-lan-attack-');
  const port = 13330;
  const settings = createSettings(home);
  settings.setLanAuthEnabled(true);
  const beforePin = settings.getLanPin();
  const attacks = [];
  const service = createDshLinkService({
    home, port, dshPort: 13331, settings,
    sessionKey: randomSessionKey(), host: ip, log: () => {},
    securityAutoStop: true,
    rateLimit: {
      attackThreshold: 2, perIpAttackThreshold: 2, maxFailures: 10, windowMs: 60_000,
      onAttack: (info) => { attacks.push(info); },
    },
  });
  await service.start();
  try {
    const login = {
      host: `${ip}:${port}`, target: ip, method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'token=WrongWrongWrong123',
    };
    for (let i = 0; i < 2; i += 1) await rawRequest(port, '/dsh-link-login', login);
    assert.equal(attacks.length, 1, 'attack detector must fire once');
    assert.equal(attacks[0].kind, 'lan');
    assert.equal(service.proxyRunning, true, 'LAN attack must not kill the gateway');
    assert.equal(settings.getLanPin(), beforePin);
    assert.equal(settings.getSecurityLock(), null, 'LAN attack must not lock public entry');
  } finally {
    await service.dispose();
    rmSync(home, { recursive: true, force: true });
  }
});

test('public guesses isolate the tunnel only and next start rotates all PINs', async () => {
  const home = testHome('dsh-link-public-attack-');
  const port = 13340;
  const dshPort = 13341;
  const mock = await mockDsh(dshPort);
  const settings = createSettings(home);
  settings.setTunnelConfig({ mode: 'named', hostname: 'demo.example.com' });
  settings.setLanAuthEnabled(true);
  const before = { lan: settings.getLanPin(), public: settings.getPublicPin() };
  const epochBeforeAttack = settings.getCredentialEpoch('public');
  const attacks = [];
  const service = createDshLinkService({
    home, port, dshPort, settings,
    sessionKey: randomSessionKey(), host: '127.0.0.1', log: () => {},
    securityAutoStop: true,
    rateLimit: {
      attackThreshold: 2, perIpAttackThreshold: 2, maxFailures: 10, windowMs: 60_000,
      onAttack: (info) => { attacks.push(info); },
    },
  });
  await service.start();
  try {
    const login = {
      host: `demo.example.com:${port}`, target: '127.0.0.1', method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'token=WrongWrongWrong123',
    };
    for (let i = 0; i < 2; i += 1) await rawRequest(port, '/dsh-link-login', login);
    assert.equal(attacks.length, 1, 'attack detector must fire once');
    assert.equal(attacks[0].kind, 'public');
    for (let i = 0; i < 40 && settings.getPublicPin() === before.public; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    assert.equal(service.proxyRunning, true, 'public attack must not kill the local console');
    assert.notEqual(settings.getPublicPin(), before.public, 'public PIN rotates immediately');
    assert.ok(Number(settings.getCredentialEpoch('public')) > Number(epochBeforeAttack),
      'attack isolation must invalidate existing public sessions');
    assert.equal(settings.getLanPin(), before.lan, 'LAN PIN stays unchanged');
    assert.equal(settings.getSecurityLock()?.scope, 'public');
  } finally {
    await service.dispose();
  }

  const next = createDshLinkService({
    home, port, dshPort, settings,
    sessionKey: randomSessionKey(), host: '127.0.0.1', log: () => {},
    rotateOnStart: true,
  });
  await next.start();
  try {
    assert.notEqual(settings.getLanPin(), before.lan, 'next start must rotate PINs');
    assert.notEqual(settings.getPublicPin(), before.public);
    assert.equal(settings.getSecurityLock(), null, 'pending lock must be consumed');
    assert.ok(settings.getLastSecurityLock(), 'last lock stays for audit display');
  } finally {
    await next.dispose();
    mock.close();
    rmSync(home, { recursive: true, force: true });
  }
});

test('admin console always authenticates on LAN and hides secrets when LAN auth is off', async () => {
  const home = testHome('dsh-link-admin-lanoff-');
  const port = 13350;
  const settings = createSettings(home);
  settings.setLanAuthEnabled(false);
  const pin = settings.getLanPin();
  const publicPin = settings.getPublicPin();
  const service = createDshLinkService({
    home, port, dshPort: 13351, settings,
    sessionKey: randomSessionKey(), host: '127.0.0.1', log: () => {},
  });
  await service.start();
  try {
    const lanHost = `192.168.1.99:${port}`;
    const guest = await rawRequest(port, '/dsh-link/admin', { host: lanHost });
    assert.equal(guest.status, 401, 'management page needs a PIN even when LAN auth is off');
    const status = await rawRequest(port, '/dsh-link/status', { host: lanHost });
    assert.equal(status.status, 401);

    const login = await rawRequest(port, '/dsh-link-login', {
      host: lanHost,
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: `token=${encodeURIComponent(pin)}&next=%2Fdsh-link%2Fadmin`,
    });
    assert.equal(login.status, 302);
    const cookie = (Array.isArray(login.headers['set-cookie']) ? login.headers['set-cookie'] : [login.headers['set-cookie']])
      .find((x) => x && x.includes('dsh_link_session='));
    const authed = await rawRequest(port, '/dsh-link/admin', {
      host: lanHost, headers: { cookie: cookie.split(';')[0] },
    });
    assert.equal(authed.status, 200);
    assert.ok(!authed.text().includes(pin));
    assert.ok(!authed.text().includes(publicPin));
    // LAN 来源即使已登录也拿不到局域网密码，只显示“本机可见”提示。
    assert.match(authed.text(), /局域网密码与二维码仅在本机控制台可见/);
  } finally {
    await service.dispose();
    rmSync(home, { recursive: true, force: true });
  }
});

test('LAN password is local-only across admin, status, RPC and plugin RPC', async () => {
  const home = testHome('dsh-link-local-only-');
  const port = 13360;
  const dshPort = 13361;
  const mock = await mockDsh(dshPort);
  const settings = createSettings(home);
  settings.setLanAuthEnabled(true);
  const lanPin = settings.getLanPin();
  const publicPin = settings.getPublicPin();
  const service = createDshLinkService({
    home, port, dshPort, settings,
    sessionKey: randomSessionKey(), host: '127.0.0.1', log: () => {},
  });
  await service.start();
  const lanHost = `192.168.1.77:${port}`;
  try {
    const login = await rawRequest(port, '/dsh-link-login', {
      host: lanHost,
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: `token=${encodeURIComponent(lanPin)}`,
    });
    const cookie = (Array.isArray(login.headers['set-cookie']) ? login.headers['set-cookie'] : [login.headers['set-cookie']])
      .find((x) => x && x.includes('dsh_link_session=')).split(';')[0];

    const admin = await rawRequest(port, '/dsh-link/admin', { host: lanHost, headers: { cookie } });
    assert.equal(admin.status, 200);
    assert.ok(!admin.text().includes(lanPin), 'LAN console must not contain the LAN PIN');
    assert.match(admin.text(), /局域网密码与二维码仅在本机控制台可见/);

    const status = await rawRequest(port, '/dsh-link/status', { host: lanHost, headers: { cookie } });
    assert.equal(status.status, 200);
    const remote = JSON.parse(status.text());
    assert.equal(remote.lanPin, '');
    assert.equal(remote.lanUrl, null);
    assert.equal(remote.lanQr, null);
    assert.equal(remote.lanAddresses.length, 0, 'LAN addresses are local-only');
    assert.doesNotMatch(admin.text(), /192\.168\./, 'LAN console must not leak internal addresses');

    const rpc = await rawRequest(port, '/dsh-link/rpc', {
      host: lanHost, headers: { cookie, 'content-type': 'application/json' }, method: 'POST',
      body: JSON.stringify({ rpcId: '1', method: LINK_ENDPOINTS.status, payload: {} }),
    });
    const rpcValue = JSON.parse(rpc.text()).result.value;
    assert.equal(rpcValue.lanPin, '');
    assert.equal(rpcValue.publicPin, publicPin, 'public PIN keeps its existing source-based rule');

    // 插件 RPC 在 DSH Web 进程里，只能靠网关写入的来源头区分本机与网络端。
    const pluginRemote = await service.rpcHandler(LINK_ENDPOINTS.status, {}, {
      kind: 'public', sensitive: true, lanLocal: false,
    });
    assert.equal(pluginRemote.value.lanPin, '');
    const pluginLocal = await service.rpcHandler(LINK_ENDPOINTS.status, {}, {
      kind: 'loopback', sensitive: true, lanLocal: true,
    });
    assert.equal(pluginLocal.value.lanPin, lanPin);

    const local = await rawRequest(port, '/dsh-link/admin');
    assert.equal(local.status, 200);
    assert.ok(htmlDecode(local.text()).includes(lanPin), 'loopback console still shows the LAN PIN');
    const localStatus = JSON.parse((await rawRequest(port, '/dsh-link/status')).text());
    assert.equal(localStatus.lanPin, lanPin);
  } finally {
    await service.dispose();
    await new Promise((resolve) => mock.close(resolve));
    rmSync(home, { recursive: true, force: true });
  }
});

test('gateway forwards the real client kind to the DSH Web plugin', async () => {
  const home = testHome('dsh-link-kind-header-');
  const port = 13370;
  const dshPort = 13371;
  const seen = [];
  const mock = createServer((req, res) => {
    seen.push(String(req.headers['x-dsh-link-client-kind'] || ''));
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><html><body>mock</body></html>');
  });
  await new Promise((resolve) => mock.listen(dshPort, '127.0.0.1', resolve));
  const settings = createSettings(home);
  settings.setLanAuthEnabled(true);
  const pin = settings.getLanPin();
  const service = createDshLinkService({
    home, port, dshPort, settings,
    sessionKey: randomSessionKey(), host: '127.0.0.1', log: () => {},
  });
  await service.start();
  try {
    const lanHost = `192.168.1.88:${port}`;
    await rawRequest(port, '/', {
      host: lanHost,
      headers: { cookie: `dsh_link_session=${sessionCookie(pin, service.sessionKey, 'lan', settings.getCredentialEpoch('lan')).split('=')[1].split(';')[0]}` },
    });
    assert.ok(seen.includes('lan'), `upstream must receive lan, got ${JSON.stringify(seen)}`);
    await rawRequest(port, '/');
    assert.ok(seen.includes('loopback'), `upstream must receive loopback, got ${JSON.stringify(seen)}`);
    // LAN 客户端伪造 loopback 来源头也必须被网关覆盖成真实来源。
    const remoteCookie = (await rawRequest(port, '/dsh-link-login', {
      host: lanHost,
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: `token=${encodeURIComponent(pin)}`,
    })).headers['set-cookie'].find((x) => x.includes('dsh_link_session=')).split(';')[0];
    await rawRequest(port, '/', {
      host: lanHost,
      headers: { cookie: remoteCookie, 'x-dsh-link-client-kind': 'loopback' },
    });
    assert.equal(seen[seen.length - 1], 'lan', 'spoofed source header must be overwritten');
  } finally {
    await service.dispose();
    mock.close();
    rmSync(home, { recursive: true, force: true });
  }
});


test('unknown IPv6 hosts fail closed and IPv4-mapped loopback stays trusted', () => {
  assert.equal(classifyHost('[2606:4700::1111]:3082'), 'public');
  assert.equal(classifyHost('[2001:db8::1]'), 'public');
  assert.equal(classifyHost('::1'), 'loopback');
  assert.equal(classifyHost('[::1]:3082'), 'loopback');
  assert.equal(classifyHost('::ffff:127.0.0.1'), 'loopback');
  assert.equal(classifyHost('::ffff:192.168.1.2'), 'lan');
  assert.equal(classifyHost('[fe80::1]:3082'), 'lan');
  // 公网地址等级高于 Host 声明时，用不可伪造的源地址替代，且替代后仍是公网。
  const req = { socket: { remoteAddress: '2001:db8::5' }, headers: { host: '127.0.0.1:3082' } };
  assert.equal(classifyHost(policyHost(req, '127.0.0.1:3082')), 'public');
});

test('attack counters are isolated per entry point', () => {
  const seen = [];
  const limiter = createRateLimiter({
    attackThreshold: 15, perIpAttackThreshold: 5, maxFailures: 100,
    onAttack: (info) => seen.push(info.kind),
  });
  for (let i = 0; i < 6; i += 1) limiter.record('10.0.0.1', 'lan');
  assert.equal(seen.length, 0, 'single LAN IP below the global threshold is just a normal ban');
  for (let i = 0; i < 15; i += 1) limiter.record(`203.0.113.${i + 1}`, 'public');
  for (let i = 0; i < 5; i += 1) limiter.record('203.0.113.99', 'public');
  assert.ok(seen.includes('public'));
  assert.ok(!seen.includes('lan'));
});

test('rate limiter locks are isolated per entry point', () => {
  const limiter = createRateLimiter({
    maxFailures: 100, globalMax: 3, globalLockMs: 60_000,
    attackThreshold: 999, perIpAttackThreshold: 999,
  });
  const lanIp = '10.1.1.1';
  const publicIp = '203.0.113.7';
  for (let i = 0; i < 3; i += 1) limiter.record(lanIp, 'lan');
  assert.equal(limiter.status(lanIp, 'lan').locked, true, 'LAN global lock still bans its own source');
  assert.equal(limiter.status(publicIp, 'public').locked, false, 'LAN lock must not block public entry');
  assert.equal(limiter.status(lanIp, 'public').locked, false, 'per-IP counters must not cross entry points');
  limiter.clear(lanIp, 'lan');
  assert.equal(limiter.status(lanIp, 'lan').locked, true, 'global lock stays time-based and is not cleared by one success');
});

test('status withholds the public address along with credentials when sensitive is off', async () => {
  const home = testHome('dsh-link-redact-');
  const port = 13390;
  const dshPort = 13391;
  const mock = await mockDsh(dshPort);
  const settings = createSettings(home);
  settings.setLanAuthEnabled(false);
  const service = createDshLinkService({
    home, port, dshPort, settings,
    sessionKey: randomSessionKey(), host: '127.0.0.1', log: () => {},
  });
  const originalStatus = service.tunnel.status.bind(service.tunnel);
  service.tunnel.status = () => ({ ...originalStatus(), phase: 'running', url: 'https://demo.trycloudflare.com/' });
  await service.start();
  try {
    const full = await service.status(true, true, true);
    assert.equal(full.publicUrl, 'https://demo.trycloudflare.com/');
    const hidden = await service.status(true, false, false);
    assert.equal(hidden.publicUrl, null);
    assert.equal(hidden.tunnel.url, null);
    assert.equal(hidden.tunnel.phase, 'running', 'polling still needs the phase');
    assert.equal(hidden.publicPin, '');
    assert.equal(hidden.lanPin, '');
  } finally {
    service.tunnel.status = originalStatus;
    await service.dispose();
    await new Promise((resolve) => mock.close(resolve));
    rmSync(home, { recursive: true, force: true });
  }
});


test('local PWA entry uses a classic script and a refreshed service-worker cache', () => {
  const html = readFileSync(join(process.cwd(), 'mobile', 'index.html'), 'utf8');
  assert.match(html, /<script src="\.\/app\.js" defer><\/script>/);
  assert.doesNotMatch(html, /type="module"/, 'file:// WebView may block ES module scripts');
  const sw = readFileSync(join(process.cwd(), 'mobile', 'sw.js'), 'utf8');
  assert.match(sw, /const CACHE = 'dsh-link-v7'/, 'bump cache when entry assets change');
  const app = readFileSync(join(process.cwd(), 'mobile', 'app.js'), 'utf8');
  assert.match(app, /gatewayStatus === 403 && result\.privateHost/, 'public 403 must not be read as LAN disabled');
  assert.match(app, /function isPrivateHostname/, '403 classification needs a private-host check');
  const client = readFileSync(join(process.cwd(), 'client', 'client.js'), 'utf8');
  assert.doesNotMatch(client, /setCustom\(/, 'no undefined setCustom left in the settings panel');
});

test('admin console json-encodes inline script data against script-tag injection', async () => {
  const home = testHome('dsh-link-admin-escape-');
  const port = 13392;
  const dshPort = 13393;
  const mock = await mockDsh(dshPort);
  const settings = createSettings(home);
  const service = createDshLinkService({
    home, port, dshPort, settings, sessionKey: randomSessionKey(), host: '127.0.0.1', log: () => {},
  });
  const originalStatus = service.tunnel.status.bind(service.tunnel);
  service.tunnel.status = () => ({ ...originalStatus(), error: '</script><script>alert(1)</script>' });
  await service.start();
  try {
    const res = await rawRequest(port, '/dsh-link/admin');
    assert.equal(res.status, 200);
    const html = res.text();
    assert.doesNotMatch(html, /<\/script><script>alert\(1\)<\/script>/);
    assert.match(html, /\\u003cscript\\u003e/, 'inline JSON must escape angle brackets');
  } finally {
    service.tunnel.status = originalStatus;
    await service.dispose();
    await new Promise((resolve) => mock.close(resolve));
    rmSync(home, { recursive: true, force: true });
  }
});

test('desktop direct mode refreshes cached secret when credentials rotate on the same port', async () => {
  const home = testHome('dsh-link-secret-rotate-');
  const dshPort = 13230;
  const port = 13231;
  const oldSecret = Buffer.alloc(32, 3);
  const newSecret = Buffer.alloc(32, 7);
  const credentialFile = join(home, '.credentials.yaml');
  const writeCredentials = (secret) => {
    const text = `client-connection/browser-session:\n    secret: ${secret.toString('base64url')}\n`;
    mkdirSync(home, { recursive: true });
    writeFileSync(credentialFile, text);
  };
  writeCredentials(oldSecret);

  // 端口不变，但上游只认当前密钥（模拟桌面进程内部重启换密钥、端口复用）。
  // cookie 名由 authority 哈希决定，值里的签名随密钥变化；用完整签名比对当前 activeSecret。
  let activeSecret = oldSecret;
  const mock = createServer((req, res) => {
    const cookie = String(req.headers.cookie || '');
    const value = (cookie.match(/dsh-auth-[^=]+=(v1\.[^;\s]+)/) || [])[1] || '';
    const parts = value.split('.');
    let valid = false;
    if (parts.length === 3) {
      try {
        const padded = parts[1].replace(/-/g, '+').replace(/_/g, '/');
        const body = JSON.parse(Buffer.from(padded, 'base64').toString('utf8'));
        const expectedSig = createHmac('sha256', activeSecret).update(parts[1]).digest('base64url');
        valid = body.version === 1 && body.authority === `127.0.0.1:${dshPort}` && expectedSig === parts[2];
      } catch { /* ignore */ }
    }
    if (!valid) {
      res.writeHead(401, { 'content-type': 'text/plain' });
      res.end('dsh web authentication required; reopen the URL printed by dsh web.');
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><title>DSH</title><div id="root">rotated</div>');
  });
  await new Promise((resolve) => mock.listen(dshPort, '127.0.0.1', resolve));

  const settings = createSettings(home);
  settings.setLanAuthEnabled(false);
  const service = createDshLinkService({
    home, port, dshPort, settings, sessionKey: randomSessionKey(), host: '127.0.0.1', log: () => {},
    desktop: true,
  });
  await service.start();
  try {
    const first = await rawRequest(port, '/');
    assert.equal(first.status, 200);
    assert.match(first.text(), /rotated/);

    // 轮换凭据文件里的密钥；后台重发现必须用新 secret 覆盖缓存，否则代理仍签旧密钥 → 401。
    activeSecret = newSecret;
    writeCredentials(newSecret);
    await service.refreshDesktop();

    const afterRotate = await rawRequest(port, '/');
    assert.equal(afterRotate.status, 200, 'rotated secret must be picked up, not leak a 401');
    assert.match(afterRotate.text(), /rotated/);
  } finally {
    await service.dispose();
    await new Promise((resolve) => mock.close(resolve));
    rmSync(home, { recursive: true, force: true });
  }
});

test('desktop direct mode survives several 401s during desktop web restart', async () => {
  const home = testHome('dsh-link-desktop-restart-window-');
  const dshPort = 13250;
  const port = 13251;
  let attempts = 0;
  const mock = createServer((req, res) => {
    attempts += 1;
    // 模拟桌面 Web 重启窗口：前两次 401，第三次才带有效 cookie 就绪。
    if (attempts < 3 || !/dsh-auth-/.test(String(req.headers.cookie || ''))) {
      res.writeHead(401, { 'content-type': 'text/plain' });
      res.end('dsh web authentication required; reopen the URL printed by dsh web.');
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><title>DSH</title><div id="root">recovered</div>');
  });
  await new Promise((resolve) => mock.listen(dshPort, '127.0.0.1', resolve));

  const settings = createSettings(home);
  settings.setLanAuthEnabled(false);
  const service = createDshLinkService({
    home, port, dshPort, settings, sessionKey: randomSessionKey(), host: '127.0.0.1', log: () => {},
    desktop: true,
    desktopResolver: async () => ({ port: dshPort, authority: `127.0.0.1:${dshPort}`, secret: Buffer.alloc(32, 5) }),
  });
  await service.start();
  try {
    const res = await rawRequest(port, '/');
    assert.equal(res.status, 200, 'restart-window 401s must be retried, not shown to user');
    assert.match(res.text(), /recovered/);
    assert.ok(attempts >= 3, 'expected several upstream attempts');
  } finally {
    await service.dispose();
    await new Promise((resolve) => mock.close(resolve));
    rmSync(home, { recursive: true, force: true });
  }
});

test('desktop direct mode retries once after upstream 401 and follows rediscovered port', async () => {
  const home = testHome('dsh-link-desktop-retry-');
  const stalePort = 13220;
  const freshPort = 13221;
  const port = 13222;
  const secret = Buffer.alloc(32, 9);

  // 旧桌面进程仍监听旧端口，但对任何 cookie 都回 401（模拟重启后密钥失效）。
  const stale = createServer((req, res) => {
    res.writeHead(401, { 'content-type': 'text/plain' });
    res.end('dsh web authentication required; reopen the URL printed by dsh web.');
  });
  await new Promise((resolve) => stale.listen(stalePort, '127.0.0.1', resolve));

  // 新桌面进程要求带 dsh-auth cookie，否则 401。
  const fresh = createServer((req, res) => {
    if (!/dsh-auth-/.test(String(req.headers.cookie || ''))) {
      res.writeHead(401, { 'content-type': 'text/plain' });
      res.end('dsh web authentication required');
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><title>DSH</title><div id="root">fresh</div>');
  });
  await new Promise((resolve) => fresh.listen(freshPort, '127.0.0.1', resolve));

  const settings = createSettings(home);
  settings.setLanAuthEnabled(false);
  let currentPort = stalePort;
  let rediscoveries = 0;
  const service = createDshLinkService({
    home, port, dshPort: 13081, settings, sessionKey: randomSessionKey(), host: '127.0.0.1', log: () => {},
    desktop: true,
    desktopResolver: async () => {
      rediscoveries += 1;
      // 首次请求触发 401 时，模拟桌面进程已切到新端口。
      if (rediscoveries > 1) currentPort = freshPort;
      return { port: currentPort, authority: `127.0.0.1:${currentPort}`, secret };
    },
  });
  await service.start();
  try {
    // 第一次请求就应拿到新端口的成功响应，而不是把 401 暴露给用户。
    const res = await rawRequest(port, '/');
    assert.equal(res.status, 200);
    assert.match(res.text(), /fresh/);
    assert.ok(rediscoveries >= 2, '401 must trigger rediscovery before retry');
  } finally {
    await service.dispose();
    stale.close();
    fresh.close();
    rmSync(home, { recursive: true, force: true });
  }
});

// P0 回归：客户端 socket 被 RST（手机 WebView 断连/探测脚本超时）时，
// 未监听的 socket 'error' 事件会让 Node 抛出未捕获异常、直接干掉整个网关进程。
// 这里主动制造一次 RST，确认网关仍存活且能继续服务。
test('gateway survives a client socket reset (ECONNRESET) without crashing', async () => {
  const home = testHome('dsh-link-reset-');
  const dshPort = 13360;
  const port = 13361;
  const mock = await mockDsh(dshPort);
  const settings = createSettings(home);
  const service = createDshLinkService({ home, port, dshPort, settings, sessionKey: randomSessionKey(), host: '127.0.0.1', log: () => {} });
  await service.start();
  try {
    // 建立一个 TCP 连接后立刻用 RST 强制断开，模拟对端异常关闭。
    await new Promise((resolve) => {
      const socket = createConnection({ host: '127.0.0.1', port });
      socket.on('connect', () => socket.resetAndDestroy());
      // 服务端可能已经关闭连接，两端都算完成。
      socket.on('error', () => resolve());
      socket.on('close', () => resolve());
    });
    // 给未捕获异常一个事件循环 tick 的时间暴露出来。
    await new Promise((resolve) => setTimeout(resolve, 100));
    const health = await rawRequest(port, '/dsh-link/health');
    assert.equal(health.status, 200, 'gateway must still be alive after a client RST');
  } finally {
    await service.dispose();
    mock.close();
    rmSync(home, { recursive: true, force: true });
  }
});
