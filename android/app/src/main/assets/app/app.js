// DSH Link 手机端：配对、状态检测、扫码、打开同屏会话。
// 这里不保存会话副本；会话数据始终在电脑端 DSH，手机只建立实时连接。

const $ = (id) => document.getElementById(id);
const STORE = 'dsh-link-connections';
const STATUS_POLL_MS = 5000;
// PWA 没有 Keystore：密码只留在当前页面内存，localStorage 仅保存地址与名称，
// 避免同源的 DSH Web 页面（或 XSS）读取到已配对密码。
const memoryPins = new Map();

let statusTimer = null;
let renderSeq = 0;

const DEVICE_ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>';

// 403 只有在私网/本机地址上才表示「网关在、局域网开关关闭」。
// 公网隧道的 403 多半是 Cloudflare 拦截或隧道已失效，不能当成网关可达。
function isPrivateHostname(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return false;
  if (h === 'localhost' || h === '0.0.0.0' || h.endsWith('.local')) return true;
  if (/^127\./.test(h)) return true;
  if (/^10\./.test(h)) return true;
  if (/^192\.168\./.test(h)) return true;
  return /^172\.(1[6-9]|2\d|3[01])\./.test(h);
}

function toast(message) {
  const el = $('toast');
  el.textContent = message;
  el.classList.add('show');
  clearTimeout(el._timer);
  el._timer = setTimeout(() => el.classList.remove('show'), 2400);
}

function showConnecting(text = '正在验证访问密码…') {
  const el = $('connecting');
  if (!el) return;
  $('connectingText').textContent = text;
  el.classList.remove('hidden');
}

function hideConnecting() {
  $('connecting')?.classList.add('hidden');
}

function parseConnections(raw) {
  const parsed = JSON.parse(raw || '[]');
  return Array.isArray(parsed) ? parsed : [];
}

function loadConnections() {
  // APK 的连接密码放在 Android Keystore 加密存储里。
  try {
    if (window.DshNative && typeof window.DshNative.getConnections === 'function') {
      const list = parseConnections(window.DshNative.getConnections());
      if (list.length) return list;
      const legacy = parseConnections(localStorage.getItem(STORE));
      if (legacy.length) {
        saveConnections(legacy);
        localStorage.removeItem(STORE);
        return legacy;
      }
      return list;
    }
  } catch { /* fall through */ }
  let list = [];
  try { list = parseConnections(localStorage.getItem(STORE)); } catch { /* ignore */ }
  // 一次性迁移历史明文密码到内存，并从 localStorage 抹掉。
  let migrated = false;
  for (const item of list) {
    if (item.pin) { memoryPins.set(item.host, item.pin); migrated = true; }
  }
  if (migrated) {
    try {
      localStorage.setItem(STORE, JSON.stringify(list.map(({ name, host }) => ({ name, host }))));
    } catch { /* ignore */ }
  }
  return list.map((item) => ({ ...item, pin: memoryPins.get(item.host) || '' }));
}

function saveConnections(list) {
  const safe = list.slice(0, 12);
  try {
    if (window.DshNative && typeof window.DshNative.saveConnections === 'function') {
      window.DshNative.saveConnections(JSON.stringify(safe));
      return;
    }
  } catch { /* fall through */ }
  const keep = new Set(safe.map((item) => item.host));
  for (const item of safe) {
    if (item.pin) memoryPins.set(item.host, item.pin);
  }
  for (const key of [...memoryPins.keys()]) if (!keep.has(key)) memoryPins.delete(key);
  // 只持久化非敏感字段；密码随页面生命周期消失。
  try {
    localStorage.setItem(STORE, JSON.stringify(safe.map(({ name, host }) => ({ name, host }))));
  } catch { /* ignore */ }
}

function normalizeHost(input) {
  let value = String(input || '').trim();
  if (!value) throw new Error('请输入网关地址');
  if (!/^https?:\/\//i.test(value)) value = `http://${value}`;
  const url = new URL(value);
  url.hash = '';
  url.pathname = '/';
  url.search = '';
  return url.toString().replace(/\/$/, '');
}

async function probeHost(host, timeoutMs = 1600) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const base = String(host).replace(/\/$/, '');
  let privateHost = false;
  try { privateHost = isPrivateHostname(new URL(base).hostname); } catch { /* ignore */ }
  try {
    const [gatewayRes, upstreamRes] = await Promise.all([
      fetch(`${base}/dsh-link/health`, { signal: controller.signal, cache: 'no-store' }),
      fetch(`${base}/dsh-link/upstream`, { signal: controller.signal, cache: 'no-store' }),
    ]);
    const gateway = gatewayRes.ok && !!(await gatewayRes.json().catch(() => null))?.ok;
    const upstream = upstreamRes.ok && !!(await upstreamRes.json().catch(() => null))?.ok;
    return { gateway: !!gateway, dsh: !!upstream, gatewayStatus: gatewayRes.status, upstreamStatus: upstreamRes.status, privateHost };
  } catch {
    return { gateway: false, dsh: false, privateHost };
  } finally {
    clearTimeout(timer);
  }
}

function setState(card, state, label) {
  card.dataset.state = state;
  const el = card.querySelector('.device-state span');
  if (el) el.textContent = label;
}

function stateFromProbe(result) {
  if (result.gatewayStatus === 403 && result.privateHost) return ['off', '局域网已关闭 · 请在电脑端开启'];
  if (result.gatewayStatus === 403) return ['off', '公网地址不可用 · 请检查隧道'];
  if (result.gatewayStatus === 401) return ['warn', '网关需要授权 · 请在浏览器完成登录'];
  if (result.dsh) return ['online', '桌面 DSH 在线 · 实时同步'];
  if (result.gateway) return ['warn', '网关在线 · 电脑端 DSH 未就绪'];
  return ['off', '离线 · 检查电脑是否开机'];
}

async function refreshCard(card, item, seq = renderSeq, initial = false) {
  if (initial) card.dataset.state = 'checking';
  const result = await probeHost(item.host);
  if (seq !== renderSeq || !card.isConnected) return;
  const [state, label] = stateFromProbe(result);
  setState(card, state, label);
  updateStatusStrip(loadConnections());
}

function refreshAllStatuses() {
  if ($('home').classList.contains('hidden')) return;
  const seq = renderSeq;
  const list = loadConnections();
  for (const card of $('connections').querySelectorAll('.card[data-host]')) {
    const item = list.find((x) => x.host === card.dataset.host);
    if (item) void refreshCard(card, item, seq);
  }
}

function startStatusPolling() {
  stopStatusPolling();
  statusTimer = setInterval(refreshAllStatuses, STATUS_POLL_MS);
}

function stopStatusPolling() {
  if (statusTimer) clearInterval(statusTimer);
  statusTimer = null;
}

function render() {
  const seq = ++renderSeq;
  const list = loadConnections();
  const box = $('connections');
  box.innerHTML = '';
  $('connCount').textContent = `${list.length} 台`;

  if (!list.length) {
    const empty = document.createElement('div');
    empty.className = 'card empty-card';
    empty.innerHTML = '<b>还没有已配对电脑</b>扫码或输入电脑端显示的网关地址与密码，即可连接。';
    box.appendChild(empty);
    updateStatusStrip([]);
    return;
  }

  for (const item of list) {
    const card = document.createElement('div');
    card.className = 'card';
    card.dataset.host = item.host;
    card.dataset.state = 'checking';

    const icon = document.createElement('div');
    icon.className = 'device-icon';
    icon.innerHTML = DEVICE_ICON;

    const info = document.createElement('div');
    info.className = 'device-info';
    const name = document.createElement('p');
    name.className = 'device-name';
    name.textContent = item.name || '我的电脑';
    const host = document.createElement('p');
    host.className = 'device-host';
    host.textContent = item.host;
    const state = document.createElement('div');
    state.className = 'device-state';
    state.innerHTML = '<i></i><span>检测连接…</span>';
    info.append(name, host, state);

    const actions = document.createElement('div');
    actions.className = 'card-actions';
    const open = document.createElement('button');
    open.className = 'mini';
    open.textContent = '打开';
    open.onclick = () => openRemote(item);
    const del = document.createElement('button');
    del.className = 'mini ghost';
    del.textContent = '删除';
    del.onclick = () => {
      saveConnections(list.filter((x) => x.host !== item.host));
      render();
    };
    actions.append(open, del);

    card.append(icon, info, actions);
    box.appendChild(card);

    void refreshCard(card, item, seq, true);
  }
  updateStatusStrip(list);
}

function updateStatusStrip(list) {
  const strip = $('statusStrip');
  const text = $('statusText');
  strip.classList.remove('online', 'warn');
  if (!list.length) {
    text.textContent = '尚未配对电脑 · 扫码即可开始';
    return;
  }
  const states = [...$('connections').querySelectorAll('.card')].map((c) => c.dataset.state);
  if (states.includes('online')) {
    strip.classList.add('online');
    text.textContent = '已连接 · 正在实时同步桌面会话';
  } else if (states.includes('checking')) {
    text.textContent = '正在检测电脑连接…';
  } else if (states.includes('warn')) {
    strip.classList.add('warn');
    text.textContent = '网关可达，但桌面 DSH Web 未就绪';
  } else {
    text.textContent = '未检测到在线电脑 · 请检查网络或开机状态';
  }
}

// 认证不体现在可见 URL 里：APK 用原生请求提交密码并把会话 cookie 注入 WebView；
// 浏览器/PWA 用同源 POST。连接地址始终保持干净，密码只保存在本机。
let connecting = null;
function endConnecting(hide = true) {
  if (!connecting) return null;
  const current = connecting;
  connecting = null;
  for (const timer of current.timers) clearTimeout(timer);
  if (hide) hideConnecting();
  return current;
}
function beginConnecting(pin) {
  endConnecting(false);
  const controller = new AbortController();
  connecting = {
    controller,
    timers: [
      setTimeout(() => showConnecting('正在打开桌面会话…'), 1200),
      setTimeout(() => showConnecting('电脑响应较慢，请稍候…'), 3500),
      // 代理半开时 fetch 可能永远 pending；原生登录最长 16 秒。
      // 17 秒兜底保证导航未发生时遮罩一定能撤掉，不会把用户锁在首页。
      setTimeout(() => { endConnecting(); toast('连接耗时较长，请重试'); }, 17000),
      setTimeout(() => controller.abort(), 10000),
    ],
  };
  showConnecting(pin ? '正在验证访问密码…' : '正在打开桌面会话…');
  return controller;
}
// 原生登录失败时由 APK 回调这里，撤掉遮罩并提示，不再把用户带离首页。
window.dshLinkAuthFailed = (message) => {
  endConnecting();
  if (message) toast(message);
};
window.addEventListener('pagehide', () => endConnecting(false));
window.addEventListener('beforeunload', () => endConnecting(false));

async function authorizeAndOpen(host, pin) {
  const base = String(host).replace(/\/$/, '');
  let controller = beginConnecting(pin);
  if (!pin) {
    endConnecting(false);
    window.location.href = `${base}/`;
    return;
  }
  if (window.DshNative) {
    try {
      // 桥调用成功仅表示已交给原生登录；保留遮罩直到页面导航。
      // 原生失败会回调 dshLinkAuthFailed，静默拒绝也有 17 秒兜底。
      window.DshNative.openRemote(base, pin);
      return;
    } catch {
      controller = beginConnecting(pin); // 重开一套定时器后退回浏览器 POST
    }
  }
  try {
    const res = await fetch(`${base}/dsh-link-login`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: `token=${encodeURIComponent(pin)}`,
      redirect: 'follow',
      signal: controller.signal,
    });
    if (!res.ok) { endConnecting(); toast('密码验证失败，请重新输入'); return; }
  } catch {
    endConnecting();
    toast('无法自动验证，将打开登录页');
  }
  endConnecting(false);
  window.location.href = `${base}/`;
}

function openRemote(item) {
  void authorizeAndOpen(item.host, item.pin);
}

async function verifyAndSave(hostInput, pinInput) {
  const host = normalizeHost(hostInput);
  const pin = String(pinInput || '').trim();
  if (!pin) throw new Error('请输入访问密码');
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6000);
  const probe = new URL(`${host}/dsh-link/health`);
  let res;
  try {
    res = await fetch(probe, { redirect: 'follow', cache: 'no-store', signal: controller.signal });
  } catch {
    clearTimeout(timer);
    throw new Error('无法连接电脑，请检查地址、端口与网络');
  }
  if (!res.ok) {
    clearTimeout(timer);
    throw new Error(`连接被拒绝（HTTP ${res.status}），请检查地址`);
  }

  // 配对时必须先验证密码，不能把任意输入的密码存下来再等打开时失败。
  // 专用校验接口不种 cookie、不代理业务，避免跨源 fetch 登录的 cookie 误判。
  const verify = new URL(`${host}/dsh-link/verify`);
  let verified;
  try {
    verified = await fetch(verify, {
      method: 'POST',
      credentials: 'omit',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: `token=${encodeURIComponent(pin)}`,
      signal: controller.signal,
      cache: 'no-store',
    });
  } catch {
    clearTimeout(timer);
    throw new Error('无法验证访问密码，请检查网络或稍后重试');
  }
  clearTimeout(timer);
  if (verified.status === 401) throw new Error('访问密码不正确，请重新输入');
  if (verified.status === 429) throw new Error('尝试次数过多，请稍后再试');
  if (!verified.ok) throw new Error(`密码验证失败（HTTP ${verified.status}）`);

  // 认证交给 WebView 顶层导航：原生用 POST 换 cookie 后加载干净地址，
  // PWA 则由登录接口种同源 cookie。密码不会进入可见 URL。

  const list = loadConnections();
  const next = { name: new URL(host).hostname, host, pin };
  saveConnections([next, ...list.filter((x) => x.host !== host)]);
  return next;
}

function show(id) {
  for (const name of ['home', 'addForm', 'scanView']) $(name).classList.toggle('hidden', name !== id);
  if (id === 'home') {
    // 回首页时强制撤掉连接遮罩，避免残留的全层挡住所有按钮。
    hideConnecting();
    render();
    startStatusPolling();
  } else {
    stopStatusPolling();
  }
}

$('btnAdd').onclick = () => { $('formError').textContent = ''; show('addForm'); };
$('btnCancel').onclick = () => show('home');
$('btnScanCancel').onclick = () => { stopScan(); show('home'); };
$('btnScanManual').onclick = () => { stopScan(); $('formError').textContent = ''; show('addForm'); };
async function adminReachable(adminUrl) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1800);
  const base = String(adminUrl).replace(/\/dsh-link\/admin\/?$/, '');
  try {
    // 必须校验网关自己的健康响应：公网隧道关闭后 Cloudflare 仍会返回错误页，
    // 旧逻辑只判断“请求没抛异常”，会把失效隧道误判为可达。
    const res = await fetch(`${base}/dsh-link/health`, { signal: controller.signal, cache: 'no-store' });
    // 只有私网/本机来源的 403 才说明网关在、只是 LAN 被关闭；
    // 公网 403 多半是 Cloudflare 拦截或隧道失效，不能据此打开控制台。
    if (res.status === 403) {
      try { return isPrivateHostname(new URL(base).hostname); } catch { return false; }
    }
    if (!res.ok) return false;
    const data = await res.json().catch(() => null);
    return data?.ok === true && data?.service === 'dsh-link';
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

$('btnAdmin').onclick = async () => {
  const list = loadConnections();
  if (!list.length) { toast('请先添加并连接一台电脑'); return; }
  const btn = $('btnAdmin');
  btn.disabled = true;
  try {
    // 配置文件里第一台可能是已关闭的公网地址；逐个探测，打开真正可达的控制台。
    for (const item of list) {
      const url = `${String(item.host).replace(/\/$/, '')}/dsh-link/admin`;
      if (await adminReachable(url)) {
        // 同窗导航：Android WebView 对 target=_blank 的新窗口支持不稳定，容易黑屏。
        window.location.href = url;
        return;
      }
    }
    toast('没有可达的电脑：请确认手机与电脑在同一局域网，或先在电脑端开启访问');
  } finally {
    btn.disabled = false;
  }
};
$('btnConnect').onclick = async () => {
  const btn = $('btnConnect');
  btn.disabled = true;
  btn.textContent = '正在验证…';
  try {
    const item = await verifyAndSave($('hostInput').value, $('pinInput').value);
    toast('配对成功，正在打开会话');
    openRemote(item);
  } catch (err) {
    $('formError').textContent = err.message;
  } finally {
    btn.disabled = false;
    btn.textContent = '连接并打开 DSH';
  }
};

$('btnSyncInfo').onclick = () => $('syncModal').classList.remove('hidden');
$('btnSyncClose').onclick = () => $('syncModal').classList.add('hidden');
$('syncModal').onclick = (e) => { if (e.target === $('syncModal')) $('syncModal').classList.add('hidden'); };

// 扫码：Android 壳用原生扫码；浏览器优先 BarcodeDetector；都不支持则提示手动输入。
let scanTimer = null;
function applyScannedText(text) {
  try {
    const url = new URL(text);
    // 地址里的 token 一律丢弃：密码只能由用户手动输入并经 /dsh-link/verify 校验，
    // 恶意二维码不能预填密码诱导连接到假页面。
    url.search = '';
    url.hash = '';
    $('hostInput').value = url.toString().replace(/\/$/, '');
    $('pinInput').value = '';
    show('addForm');
    toast('已识别地址，请输入电脑端显示的密码');
  } catch {
    toast('二维码内容不是有效的 DSH Link 地址');
  }
}
window.dshLinkScanned = applyScannedText;

async function startScan() {
  const box = $('scanBox');
  if (window.DshNative && typeof window.DshNative.scan === 'function') {
    window.DshNative.scan();
    return;
  }
  show('scanView');
  if (!('BarcodeDetector' in window)) {
    box.textContent = '当前浏览器不支持扫码，请手动输入地址和密码。';
    return;
  }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
    const video = document.createElement('video');
    video.srcObject = stream;
    video.setAttribute('playsinline', '');
    await video.play();
    box.innerHTML = '';
    box.appendChild(video);
    const detector = new BarcodeDetector({ formats: ['qr_code'] });
    scanTimer = setInterval(async () => {
      try {
        const codes = await detector.detect(video);
        if (!codes.length) return;
        stopScan();
        applyScannedText(codes[0].rawValue);
      } catch { /* ignore */ }
    }, 500);
  } catch (err) {
    box.textContent = `无法启动相机：${err.message}`;
  }
}
function stopScan() {
  if (scanTimer) { clearInterval(scanTimer); scanTimer = null; }
  const video = $('scanBox')?.querySelector('video');
  if (video?.srcObject) video.srcObject.getTracks().forEach((t) => t.stop());
}
$('btnScan').onclick = startScan;

// 不再从 URL 里的 token 自动保存配对信息：任何密码必须先经过 /dsh-link/verify 校验。
try {
  const here = new URL(location.href);
  if (here.searchParams.has('token')) {
    here.searchParams.delete('token');
    history.replaceState(null, '', here);
  }
} catch { /* ignore */ }

show('home');

// 从后台切回、屏幕点亮或网络恢复时立即刷新一次，不必等轮询周期。
document.addEventListener('visibilitychange', () => { if (!document.hidden) refreshAllStatuses(); });
window.addEventListener('focus', refreshAllStatuses);
window.addEventListener('pageshow', refreshAllStatuses);
window.addEventListener('online', refreshAllStatuses);

if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('./sw.js').catch(() => {});
}
