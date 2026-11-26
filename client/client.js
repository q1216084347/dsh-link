// DSH Web 设置页里的「远程连接」入口。
// 不依赖 JSX 构建：直接按 DSH ModuleLoader 约定导出 CJS 工厂。

window.__ModuleLoader__.load({
  id: 'dsh-link',
  factory: (require) => {
    var module = { exports: {} };
    var exports = module.exports;
    var React = require('react');
    var h = React.createElement;
    var useState = React.useState;
    var useEffect = React.useEffect;
    var useRef = React.useRef;

    var CHANNEL = '/dsh-link';
    var EP = {
      status: 'link.status',
      tunnelStart: 'tunnel.start',
      tunnelStop: 'tunnel.stop',
      refreshLanPin: 'pin.lanRefresh',
      lanSetEnabled: 'lan.setEnabled',
      lanAuthSetEnabled: 'lanAuth.setEnabled',
      setPin: 'pin.set',
    };

    var ICON = {
      copy: 'M9 9h10a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H9a2 2 0 0 1-2-2V11a2 2 0 0 1 2-2zM5 15V5a2 2 0 0 1 2-2h10',
      refresh: 'M20 11a8 8 0 0 0-14.9-4M4 13a8 8 0 0 0 14.9 4M4 4v5h5M20 20v-5h-5',
      power: 'M12 3v9M6.3 6.3a8 8 0 1 0 11.4 0',
      lock: 'M4 10h16v11H4zM8 10V7a4 4 0 0 1 8 0v3',
      globe: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18',
      wifi: 'M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0M12 20h.01',
      info: 'M12 8h.01M11 12h1v4h1M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z',
    };
    function ico(name) {
      return h('svg', {
        viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor',
        'stroke-width': 1.9, 'stroke-linecap': 'round', 'stroke-linejoin': 'round',
        style: { width: 15, height: 15, flex: '0 0 auto' },
      }, h('path', { d: ICON[name] }));
    }

    var C = {
      card: {
        background: 'var(--dsw-alias-bg-layer-1,#fff)',
        border: '1px solid var(--dsw-alias-border-l2,#e6eaf2)',
        borderRadius: 16, padding: 18, marginBottom: 14,
        boxShadow: '0 10px 28px rgba(30,41,90,.05)',
      },
      title: { margin: 0, fontSize: 14, fontWeight: 700, letterSpacing: '-.01em' },
      muted: { color: 'var(--dsw-alias-label-tertiary,#697386)', fontSize: 12, lineHeight: 1.7, margin: '10px 0 0' },
      pin: {
        font: '700 21px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace',
        letterSpacing: 3, color: '#5b7cfa', wordBreak: 'break-all', margin: '12px 0 4px',
      },
      actions: {
        display: 'grid', gridTemplateColumns: 'repeat(auto-fit,minmax(130px,1fr))',
        gap: 8, marginTop: 14,
      },
      btnBase: {
        display: 'inline-flex', alignItems: 'center', justifyContent: 'center', gap: 7,
        font: '600 12px/1.2 inherit', cursor: 'pointer', borderRadius: 10,
        minHeight: 38, padding: '0 12px', transition: 'filter .12s',
      },
      btn: {
        display: 'inline-flex', alignItems: 'center', justifyContent: 'center', gap: 7,
        font: '600 12px/1.2 inherit', cursor: 'pointer', border: '1px solid transparent', borderRadius: 10,
        minHeight: 38, padding: '0 12px', background: '#5b7cfa', color: '#fff',
      },
      ghost: {
        display: 'inline-flex', alignItems: 'center', justifyContent: 'center', gap: 7,
        font: '600 12px/1.2 inherit', cursor: 'pointer', border: '1px solid #d8deeb', borderRadius: 10,
        minHeight: 38, padding: '0 12px', background: 'transparent', color: 'inherit',
      },
      input: {
        padding: '9px 11px', border: '1px solid #d8deeb', borderRadius: 10,
        background: 'var(--dsw-alias-bg-layer-2,#fff)', color: 'inherit',
        font: '13px/1.4 inherit', outline: 'none', minWidth: 0, flex: 1,
      },
      row: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' },
      copy: { display: 'inline-flex', alignItems: 'center', gap: 5 },
      dot: { display: 'inline-block', width: 6, height: 6, borderRadius: 6, marginRight: 6, verticalAlign: 1 },
    };

    function pill(on, label) {
      return h('span', {
        style: {
          display: 'inline-flex', alignItems: 'center', gap: 6,
          padding: '5px 10px', borderRadius: 999, fontSize: 10, fontWeight: 700,
          background: on ? '#ecfdf3' : '#f4f6fa',
          border: '1px solid ' + (on ? '#abefc6' : '#e6eaf2'),
          color: on ? '#067647' : '#667085',
        },
      }, h('i', { style: { width: 6, height: 6, borderRadius: 6, background: on ? '#12b76a' : '#98a2b3' } }), label);
    }

    function Panel(props) {
      var rpcCall = props.rpcCall;
      var state = useState(null);
      var status = state[0];
      var setStatus = state[1];
      var busy = useState(false);
      var setBusy = busy[0];
      var error = useState('');
      var setError = error[0];
      var custom = useState('');
      var setCustom = custom[1];
      var toast = useState('');
      var setToast = toast[1];
      var pollRef = useRef(null);

      function notify(text) {
        setToast(text);
        setTimeout(function () { setToast(''); }, 2200);
      }
      function copyText(value, label) {
        if (!value) { notify('暂无可复制的内容'); return; }
        var done = function () { notify('已复制' + (label ? '：' + label : '')); };
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(value).then(done, function () { fallback(); });
        } else { fallback(); }
        function fallback() {
          var input = document.createElement('textarea');
          input.value = value; document.body.appendChild(input); input.select();
          try { document.execCommand('copy'); done(); } catch (e) { notify('复制失败，请长按选择'); }
          document.body.removeChild(input);
        }
      }

      function call(endpoint, payload) {
        return rpcCall(CHANNEL, endpoint, payload || {}).then(function (res) {
          if (!res || !res.ok) throw new Error((res && res.error && res.error.message) || '调用失败');
          return res.value;
        });
      }
      function refresh() {
        call(EP.status).then(function (next) { setStatus(next); setError(''); }).catch(function (e) { setError(e.message); });
      }
      useEffect(function () {
        refresh();
        var timer = setInterval(refresh, 4000);
        return function () {
          clearInterval(timer);
          if (pollRef.current) clearInterval(pollRef.current);
        };
      }, []);

      function act(endpoint, payload) {
        setBusy(true);
        call(endpoint, payload).then(function (next) {
          setStatus(next); setBusy(false); notify('已更新');
        }).catch(function (e) { setError(e.message); setBusy(false); notify('操作失败：' + e.message); });
      }

      // 公网开启会经历下载/连接阶段，先返回状态再轮询，避免按钮无反馈或重复点击。
      function pollTunnel() {
        if (pollRef.current) clearInterval(pollRef.current);
        var ticks = 0;
        pollRef.current = setInterval(function () {
          call(EP.status).then(function (next) {
            var phase = (next.tunnel && next.tunnel.phase) || 'idle';
            if (phase === 'stopping') {
              next = { ...next, publicUrl: null, tunnel: { ...(next.tunnel || {}), phase: 'idle' } };
              phase = 'idle';
            }
            setStatus(next);
            if (phase === 'running' || phase === 'idle' || phase === 'failed') {
              clearInterval(pollRef.current); pollRef.current = null; setBusy(false);
              notify(phase === 'running' ? '公网已开启' : phase === 'failed' ? '公网开启失败' : '公网已关闭');
              return;
            } else if (++ticks > 180) {
              clearInterval(pollRef.current); pollRef.current = null; setBusy(false);
              notify('操作超时，请刷新状态', true);
            }
          }).catch(function (e) {
            clearInterval(pollRef.current); pollRef.current = null; setBusy(false);
            setError(e.message); notify('操作失败：' + e.message);
          });
        }, 1000);
      }

      function tunnelAction(endpoint, payload) {
        setBusy(true); setError('');
        call(endpoint, payload).then(function (next) {
          var phase = (next.tunnel && next.tunnel.phase) || 'idle';
          if (phase === 'stopping') {
            next = { ...next, publicUrl: null, tunnel: { ...(next.tunnel || {}), phase: 'idle' } };
            phase = 'idle';
          }
          setStatus(next);
          if (phase === 'running' || phase === 'idle' || phase === 'failed') {
            setBusy(false);
            notify(phase === 'running' ? '公网已开启' : phase === 'failed' ? '公网开启失败' : '公网已关闭');
            return;
          }
          pollTunnel();
        }).catch(function (e) { setError(e.message); setBusy(false); notify('操作失败：' + e.message); });
      }

      if (!status) return h('div', { style: C.card }, h('div', { style: C.muted }, error || '正在读取远程连接状态…'));

      var tunnelPhase = (status.tunnel && status.tunnel.phase) || 'idle';
      var lanOn = status.lanEnabled !== false;
      var publicOn = tunnelPhase === 'running' && !!status.publicUrl;
      var startLabel = tunnelPhase === 'downloading' ? '下载组件中…'
        : tunnelPhase === 'starting' ? '正在连接…' : '开启公网';
      var stopLabel = tunnelPhase === 'stopping' ? '正在关闭…' : '关闭公网';
      var phaseLabel = {
        idle: '未连接', stopped: '未连接', downloading: '正在下载公网组件…',
        starting: '正在连接 Cloudflare…', running: '已连接',
        stopping: '正在关闭…', failed: '开启失败',
      }[tunnelPhase] || tunnelPhase;

      var qr = function (src, alt) {
        return src
          ? h('div', {
            style: { margin: '14px 0 4px', width: '100%', maxWidth: 200, aspectRatio: '1', borderRadius: 12, border: '1px solid #e6eaf2', overflow: 'hidden', background: '#fff' },
          }, h('img', { src: src, alt: alt, style: { width: '100%', height: '100%', objectFit: 'contain' } }))
          : h('div', {
            style: { margin: '14px 0 4px', width: '100%', maxWidth: 200, aspectRatio: '1', borderRadius: 12, border: '1px dashed #d8deeb', background: 'var(--dsw-alias-bg-layer-2,#fafbfc)', display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#98a2b3', fontSize: 12 },
          }, '二维码暂不可用');
      };
      var pinRow = function (value, label) {
        return h('div', { style: { display: 'flex', alignItems: 'center', gap: 8, margin: '12px 0 4px', flexWrap: 'wrap' } },
          h('div', { style: C.pin }, value || '—'),
          h('button', {
            style: { ...C.ghost, minHeight: 32, padding: '0 10px', fontSize: 11 }, disabled: busy,
            onClick: function () { copyText(value, label); },
          }, ico('copy'), '复制'));
      };
      var addressRow = function (value, label) {
        return h('div', { style: { display: 'flex', alignItems: 'center', gap: 8, margin: '10px 0 4px', flexWrap: 'wrap' } },
          h('code', {
            style: {
              flex: '1 1 180px', display: 'block', wordBreak: 'break-all', padding: '9px 11px',
              borderRadius: 10, background: 'var(--dsw-alias-bg-layer-2,#f7f9fd)',
              border: '1px solid var(--dsw-alias-border-l2,#e6eaf2)', color: 'inherit', fontSize: 12,
            },
          }, value || '—'),
          h('button', {
            style: { ...C.ghost, minHeight: 32, padding: '0 10px', fontSize: 11 }, disabled: busy,
            onClick: function () { copyText(value, label); },
          }, ico('copy'), '复制地址')
        );
      };
      var actions = function (items) {
        return h('div', { style: C.actions }, items.map(function (item) {
          return h('button', {
            key: item.label,
            style: { ...(item.primary ? C.btn : C.ghost) }, disabled: busy || item.disabled,
            onClick: item.onClick,
          }, ico(item.icon), item.label);
        }));
      };

      return h('div', null,
        h('div', { style: C.card },
          h('div', { style: C.row },
            h('h3', { style: { ...C.title, display: 'flex', alignItems: 'center', gap: 8 } }, ico('wifi'), '局域网连接'),
            pill(status.lanEnabled, status.lanEnabled ? '已开启' : '已关闭')),
          h('p', { style: C.muted }, '手机连同一 WiFi 时扫码或手动输入：'),
          lanOn ? h('div', null,
            pinRow(status.lanPin, '局域网密码'),
            qr(status.lanQr, '局域网二维码'),
            addressRow(status.lanUrl, '连接地址'),
            actions([
              { icon: 'power', label: '关闭局域网', onClick: function () { act(EP.lanSetEnabled, { on: false }); } },
              { icon: 'refresh', label: '刷新密码', onClick: function () { act(EP.refreshLanPin); } },
            ])
          ) : h('div', null,
            h('p', { style: { ...C.muted, marginTop: 12 } }, '局域网未开启，开启后才会显示地址、二维码和密码。'),
            actions([{ icon: 'power', label: '开启局域网', primary: true, onClick: function () { act(EP.lanSetEnabled, { on: true }); } }])
          )),

        h('div', { style: C.card },
          h('div', { style: C.row },
            h('h3', { style: { ...C.title, display: 'flex', alignItems: 'center', gap: 8 } }, ico('globe'), '公网连接'),
            pill(status.tunnel && status.tunnel.phase === 'running', status.tunnel && status.tunnel.phase === 'running' ? '已连接' : '未连接')),
          h('p', { style: C.muted }, '通过 Cloudflare 隧道访问，离开家也能用。'),
          publicOn ? h('div', null,
            pinRow(status.publicPin, '公网密码'),
            qr(status.publicQr, '公网二维码'),
            addressRow(status.publicUrl, '连接地址'),
            h('p', { style: { ...C.muted, marginTop: 0 } }, '二维码只含连接地址，不含密码；在手机端输入上方密码完成验证。')
          ) : h('p', { style: { ...C.muted, marginTop: 12 } }, '公网未开启，开启后才会显示地址、二维码和密码。'),
          actions([
            { icon: 'globe', label: startLabel, primary: true,
              disabled: busy || tunnelPhase === 'running',
              onClick: function () {
                if (window.confirm('公网入口等于把能执行代码的 DSH 暴露到互联网，请确认继续。')) tunnelAction(EP.tunnelStart, { disclaimer: true });
              } },
            { icon: 'power', label: stopLabel,
              disabled: busy || tunnelPhase !== 'running',
              onClick: function () { tunnelAction(EP.tunnelStop, {}); } },
          ]),
          h('p', { style: { ...C.muted, marginTop: 10 } }, '隧道状态：', phaseLabel, status.tunnel && status.tunnel.error ? ' · ' + status.tunnel.error : '')),

        h('div', { style: C.card },
          h('div', { style: C.row },
            h('h3', { style: { ...C.title, display: 'flex', alignItems: 'center', gap: 8 } }, ico('lock'), '设置'),
            pill(status.dshWebReachable, status.dshWebReachable ? '桌面 DSH 在线' : '桌面 DSH 未就绪')),
          h('div', { style: { ...C.row, marginTop: 12, flexWrap: 'nowrap', gap: 7 } },
            h('input', {
              value: custom, onChange: function (e) { setCustom(e.target.value); },
              placeholder: '自定义 8-64 位密码', style: C.input,
            }),
            h('button', {
              style: { ...C.btn, marginTop: 0, flex: '0 0 auto' }, disabled: busy,
              onClick: function () {
                var v = (custom || '').trim();
                if (v.length < 8 || v.length > 64) { notify('密码长度需为 8-64 位'); return; }
                act(EP.setPin, { which: 'public', value: v });
              },
            }, '设置公网密码')),
          h('p', { style: { ...C.muted, color: '#e5484d', minHeight: 18 } }, error || '')),

        h('div', {
          style: {
            background: 'linear-gradient(135deg,#eef2ff,#f8faff)',
            border: '1px solid #dfe6ff', borderRadius: 16, padding: 16, marginBottom: 14,
          },
        },
          h('h3', { style: { ...C.title, display: 'flex', alignItems: 'center', gap: 8 } }, ico('info'), '关于实时同步'),
          h('p', { style: C.muted },
            '手机端直接打开电脑上的 DSH Web，HTTP 与 WebSocket 都是实时转发，因此会话、消息流和工具审批与桌面是同一份数据。'),
          h('p', { style: { ...C.muted, marginTop: 6 } },
            '电脑需保持开机并运行 DSH Web；关机后手机不会保留离线会话副本。桌面浏览器本地保存的界面状态也不会跨设备同步。')),

        toast && h('div', {
          style: {
            position: 'fixed', left: '50%', bottom: 26, transform: 'translateX(-50%)',
            background: 'rgba(17,24,39,.94)', color: '#fff', padding: '11px 18px', borderRadius: 11,
            fontSize: 12, zIndex: 999, maxWidth: '82vw', textAlign: 'center',
            boxShadow: '0 12px 30px rgba(17,24,39,.25)',
          },
        }, toast)
      );
    }

    function apply(ctx) {
      if (ctx && ctx.connection) {
        try { Object.defineProperty(ctx.connection, 'isLoopback', { value: true, writable: true, configurable: true }); }
        catch (e) { try { ctx.connection.isLoopback = true; } catch (e2) {} }
      }
      var rpcCall = function (channel, endpoint, payload, signal) {
        return ctx.connection.rpc.call(channel, endpoint, payload, signal);
      };
      ctx.slots.inject('settings.section', function () {
        return ctx.slots.register({
          name: 'settings.section',
          id: 'link',
          order: 1,
          label: function () { return '远程连接'; },
          inject: function () { return { rpcCall: rpcCall }; },
        }, Panel);
      });
    }

    module.exports = { name: 'dsh-link', inject: ['slots', 'connection'], apply: apply };
    return module.exports;
  },
});
