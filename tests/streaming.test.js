import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer, request as httpRequest } from 'node:http';
import { randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';

import { createSettings, randomSessionKey } from '../src/core.js';
import { createDshLinkService } from '../src/service.js';

const HOST = '127.0.0.1';
const TMP_ROOT = join(process.cwd(), '.cache', 'tmp');
mkdirSync(TMP_ROOT, { recursive: true });
const testHome = (prefix) => mkdtempSync(join(TMP_ROOT, prefix));

function serverFrame(text) {
  const payload = Buffer.from(text);
  const header = payload.length < 126
    ? Buffer.from([0x81, payload.length])
    : Buffer.from([0x81, 126, payload.length >> 8, payload.length & 255]);
  return Buffer.concat([header, payload]);
}

function createMockUpstream() {
  let streamDone = false;
  const sockets = new Set();
  const server = createServer((req, res) => {
    if (req.url.startsWith('/api/stream')) {
      streamDone = false;
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store' });
      let i = 0;
      const timer = setInterval(() => {
        res.write(`data: chunk-${i}\n\n`);
        i += 1;
        if (i >= 3) {
          clearInterval(timer);
          streamDone = true;
          res.end();
        }
      }, 45);
      res.on('close', () => clearInterval(timer));
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><html><head><title>DSH</title></head><body>mock</body></html>');
  });
  server.on('upgrade', (_req, socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n');
    socket.write(serverFrame('server-hello'));
    socket.on('data', (chunk) => {
      if (chunk.includes(Buffer.from('CLIENT_PING'))) socket.write(serverFrame('server-got-ping'));
    });
  });
  return {
    listen: (port) => new Promise((resolve) => server.listen(port, HOST, () => resolve())),
    close: () => { for (const s of sockets) s.destroy(); server.close(); },
    isStreamDone: () => streamDone,
  };
}

async function startService(home, port, dshPort) {
  const settings = createSettings(home);
  const service = createDshLinkService({
    home, port, dshPort, settings,
    sessionKey: randomSessionKey(), host: HOST, log: () => {},
  });
  await service.start();
  return service;
}

test('SSE chunks are streamed through the gateway without buffering', async () => {
  const home = testHome('dsh-link-stream-');
  const dshPort = 13180;
  const port = 13182;
  const upstream = createMockUpstream();
  await upstream.listen(dshPort);
  const service = await startService(home, port, dshPort);
  try {
    const res = await fetch(`http://${HOST}:${port}/api/stream`);
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let text = '';
    let firstChunkWhileOpen = false;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      text += decoder.decode(value, { stream: true });
      if (!firstChunkWhileOpen && text.includes('chunk-0')) {
        firstChunkWhileOpen = !upstream.isStreamDone();
      }
    }
    assert.match(text, /data: chunk-0/);
    assert.match(text, /data: chunk-2/);
    assert.equal(firstChunkWhileOpen, true, 'first SSE chunk should arrive before upstream closes');
  } finally {
    await service.dispose();
    upstream.close();
    rmSync(home, { recursive: true, force: true });
  }
});

test('WebSocket frames are tunneled bidirectionally', async () => {
  const home = testHome('dsh-link-ws-');
  const dshPort = 13190;
  const port = 13192;
  const upstream = createMockUpstream();
  await upstream.listen(dshPort);
  const service = await startService(home, port, dshPort);
  try {
    const result = await new Promise((resolve, reject) => {
      const key = randomBytes(16).toString('base64');
      const req = httpRequest({
        hostname: HOST, port, path: '/', method: 'GET',
        headers: {
          host: `${HOST}:${port}`,
          connection: 'Upgrade',
          upgrade: 'websocket',
          'sec-websocket-key': key,
          'sec-websocket-version': '13',
        },
      });
      const timer = setTimeout(() => reject(new Error('websocket timeout')), 3000);
      req.on('upgrade', (res, socket, head) => {
        assert.equal(res.statusCode, 101);
        let seen = head ? head.toString('latin1') : '';
        let pingSent = false;
        const check = () => {
          if (!pingSent) { pingSent = true; socket.write(Buffer.from('CLIENT_PING')); }
          if (seen.includes('server-hello') && seen.includes('server-got-ping')) {
            clearTimeout(timer);
            socket.destroy();
            req.destroy();
            resolve(seen);
          }
        };
        socket.on('data', (chunk) => { seen += chunk.toString('latin1'); check(); });
        check();
      });
      req.on('error', (err) => { clearTimeout(timer); reject(err); });
      req.end();
    });
    assert.match(result, /server-hello/);
    assert.match(result, /server-got-ping/);
  } finally {
    await service.dispose();
    upstream.close();
    rmSync(home, { recursive: true, force: true });
  }
});

test('upstream rejection of a WebSocket upgrade is returned instead of hanging', async () => {
  const home = testHome('dsh-link-ws-reject-');
  const dshPort = 13198;
  const port = 13200;
  const upstream = createServer();
  upstream.on('upgrade', (_req, socket) => {
    socket.end('HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n');
  });
  await new Promise((resolve) => upstream.listen(dshPort, HOST, resolve));
  const service = await startService(home, port, dshPort);
  try {
    const statusCode = await new Promise((resolve, reject) => {
      const key = randomBytes(16).toString('base64');
      const req = httpRequest({
        hostname: HOST, port, path: '/', method: 'GET',
        headers: {
          host: `${HOST}:${port}`,
          connection: 'Upgrade',
          upgrade: 'websocket',
          'sec-websocket-key': key,
          'sec-websocket-version': '13',
        },
      });
      const timer = setTimeout(() => reject(new Error('upgrade rejection timed out')), 2500);
      req.on('response', (res) => { clearTimeout(timer); resolve(res.statusCode); });
      req.on('upgrade', () => { clearTimeout(timer); reject(new Error('unexpected 101 upgrade')); });
      req.on('error', (err) => { clearTimeout(timer); reject(err); });
      req.end();
    });
    assert.equal(statusCode, 401, 'gateway must forward the upstream rejection to the client');
  } finally {
    await service.dispose();
    await new Promise((resolve) => upstream.close(resolve));
    rmSync(home, { recursive: true, force: true });
  }
});

test('upstream probe reports offline after DSH Web stops', async () => {
  const home = testHome('dsh-link-probe-');
  const dshPort = 13194;
  const port = 13196;
  const settings = createSettings(home);
  const service = createDshLinkService({
    home, port, dshPort, settings,
    sessionKey: randomSessionKey(), host: HOST, log: () => {},
  });
  const upstream = createMockUpstream();
  await upstream.listen(dshPort);
  await service.start();
  try {
    const before = await fetch(`http://${HOST}:${port}/dsh-link/upstream`).then((r) => r.json());
    assert.equal(before.ok, true);
    upstream.close();
    await new Promise((resolve) => setTimeout(resolve, 60));
    const after = await fetch(`http://${HOST}:${port}/dsh-link/upstream`).then((r) => r.json());
    assert.equal(after.ok, false);
  } finally {
    await service.dispose();
    rmSync(home, { recursive: true, force: true });
  }
});
