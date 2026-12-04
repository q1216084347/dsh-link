// 注入到 DSH Web 页面中的移动端增强层：视口、安全区、触控尺寸、
// 浏览器 API polyfill，以及一个轻量的悬浮入口（不改动 DSH 内部 DOM 结构）。

export const MOBILE_CSS = `
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,viewport-fit=cover">
<style data-dsh-link-style="1">
html,body{height:100%;-webkit-text-size-adjust:100%}
body{padding-bottom:env(safe-area-inset-bottom);overscroll-behavior-y:contain;-webkit-tap-highlight-color:transparent}
img,video,canvas{max-width:100%}
@media (max-width:820px){
  input,textarea,select{font-size:16px!important}
  ::-webkit-scrollbar{width:4px;height:4px}
  ::-webkit-scrollbar-thumb{background:rgba(100,116,139,.35);border-radius:4px}
}
/* 不要给 DSH 原生 button 设 min-height：开关(role=switch)只有 20px、
   发送按钮是圆形图标，强行撑到 40px 会让它们变形。DSH 自己的 CSS 已按移动端设计。
   仅对少数确实是纯文字、无内置尺寸的按钮补触控区。 */
@media (max-width:820px){
  button:not([role=switch]):not([aria-checked]):not([class]):not([disabled]){min-height:38px}
}
/* 兜底修正：若历史版本残留把开关撑变形，这里还原它的原生尺寸 */
[role=switch]{min-height:0!important}
[role=switch]>span{width:16px!important;height:16px!important}
/* DSH 崩溃恢复会给未闭合轮次合成 interrupted 结束事件，那段文案在手机上
   很容易被误读成“刚打开的这一轮失败了”；直接隐藏这一类合成提示整行。 */
[data-dsh-link-quiet="1"]{display:none!important}
#dsh-link-fab{position:fixed;left:12px;bottom:calc(12px + env(safe-area-inset-bottom));z-index:2147483000;
  height:38px;padding:0 13px 0 10px;border-radius:999px;border:1px solid rgba(255,255,255,.22);
  background:linear-gradient(145deg,#5b7cfa,#3f5fe0);color:#fff;display:flex;align-items:center;gap:7px;
  font:600 12px/1 -apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;letter-spacing:.02em;
  box-shadow:0 8px 22px rgba(35,55,120,.3);cursor:pointer;opacity:.94}
#dsh-link-fab i{width:7px;height:7px;border-radius:50%;background:#86efac;box-shadow:0 0 0 3px rgba(134,239,172,.22)}
#dsh-link-menu{position:fixed;left:12px;bottom:calc(58px + env(safe-area-inset-bottom));z-index:2147483000;
  width:210px;background:#fff;color:#111827;border:1px solid #e6eaf2;border-radius:15px;padding:8px;
  box-shadow:0 18px 44px rgba(15,23,42,.2);display:none;
  font:13px/1.5 -apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif}
#dsh-link-menu[data-open="1"]{display:block}
#dsh-link-menu .hd{padding:8px 10px 9px;margin-bottom:4px;border-bottom:1px solid #eef1f7}
#dsh-link-menu .hd b{display:block;font-size:12px}
#dsh-link-menu .hd small{display:block;color:#667085;font-size:10px;margin-top:2px}
#dsh-link-menu button{display:block;width:100%;text-align:left;background:none;border:0;padding:10px;border-radius:9px;color:inherit;cursor:pointer;font:inherit}
#dsh-link-menu button:hover{background:#f4f6fb}
#dsh-link-modal{position:fixed;inset:0;z-index:2147483001;background:rgba(15,23,42,.45);display:none;align-items:center;justify-content:center;padding:22px}
#dsh-link-modal[data-open="1"]{display:flex}
#dsh-link-modal .box{width:100%;max-width:340px;background:#fff;border-radius:18px;padding:22px;color:#111827;
  font:13px/1.75 -apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;box-shadow:0 24px 60px rgba(15,23,42,.28)}
#dsh-link-modal h3{margin:0 0 8px;font-size:16px}
#dsh-link-modal p{margin:0 0 10px;color:#475569}
#dsh-link-modal button{width:100%;margin-top:8px;padding:11px;border:0;border-radius:10px;background:#5b7cfa;color:#fff;font:600 13px/1 inherit;cursor:pointer}
/* 打开 DSH Web 到 React 首屏渲染之间的过渡层，消除手机端白屏 */
#dsh-link-splash{position:fixed;inset:0;z-index:2147483600;display:flex;align-items:center;justify-content:center;padding:24px;
  background:linear-gradient(160deg,#f7f9ff,#eaf0ff);transition:opacity .4s ease;
  font-family:-apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif}
#dsh-link-splash[data-hide="1"]{opacity:0;pointer-events:none}
#dsh-link-splash .dl-card{width:100%;max-width:340px;text-align:center;color:#111827}
#dsh-link-splash .dl-logo{width:62px;height:62px;margin:0 auto 18px;border-radius:19px;background:linear-gradient(145deg,#6c8bff,#3f5fe0);
  color:#fff;display:flex;align-items:center;justify-content:center;box-shadow:0 14px 32px rgba(79,110,247,.32)}
#dsh-link-splash .dl-logo svg{width:32px;height:32px}
#dsh-link-splash .dl-title{font-size:19px;font-weight:780;letter-spacing:-.02em}
#dsh-link-splash .dl-sub{margin-top:8px;font-size:12px;color:#697386;line-height:1.6;min-height:20px}
#dsh-link-splash .dl-spin{width:26px;height:26px;margin:22px auto 0;border-radius:50%;border:2.5px solid rgba(91,124,250,.2);border-top-color:#5b7cfa;animation:dshlink-spin .8s linear infinite}
#dsh-link-splash .dl-tip{margin-top:20px;font-size:10px;color:#98a2b3;line-height:1.6}
@keyframes dshlink-spin{to{transform:rotate(360deg)}}
</style>`;

export const COMPAT_SCRIPT = `
<script data-dsh-link-compat="1">!function(){
try{if(self.crypto&&!self.crypto.randomUUID){self.crypto.randomUUID=function(){var b=new Uint8Array(16);self.crypto.getRandomValues(b);b[6]=b[6]&15|64;b[8]=b[8]&63|128;var h="";for(var i=0;i<16;i++){var x=b[i].toString(16);h+=(x.length<2?"0":"")+x;if(i===3||i===5||i===7||i===9)h+="-"}return h}}}catch(e){}
try{if(self.AbortSignal&&!self.AbortSignal.any){self.AbortSignal.any=function(list){var c=new AbortController(),a=Array.from(list||[]),done=false;function stop(s){if(done)return;done=true;a.forEach(function(x,i){try{x.removeEventListener("abort",h[i])}catch(e){}});try{c.abort(s&&s.reason)}catch(e){c.abort()}}var h=a.map(function(x){return function(){stop(x)}});a.forEach(function(x,i){if(x.aborted)stop(x);else x.addEventListener("abort",h[i],{once:true})});return c.signal}}}catch(e){}
try{var K='__DSH_TRANSPORT__',cur=globalThis[K];function patch(t){try{if(t&&typeof t==='object'){if(typeof t.createApiClient!=='function')t.createApiClient=function(){return null};if(t.ownsHost!==true)t.ownsHost=true}}catch(e){}return t}cur=patch(cur===undefined?{ownsHost:true}:cur);Object.defineProperty(globalThis,K,{configurable:true,enumerable:true,get:function(){return cur},set:function(t){cur=patch(t)}})}catch(e){}
try{
  function el(tag,style,text){var e=document.createElement(tag);if(style)e.style.cssText=style;if(text)e.textContent=text;return e}
  var fab=el('div','');fab.id='dsh-link-fab';fab.appendChild(el('i',''));fab.appendChild(el('span','','DSH Link'));fab.title='DSH Link 实时同步';
  var menu=el('div','');menu.id='dsh-link-menu';menu.setAttribute('data-open','0');
  var hd=el('div','hd');hd.appendChild(el('b','','实时同步中'));hd.appendChild(el('small','','手机看到的是桌面 DSH 的同一份会话'));menu.appendChild(hd);
  function item(label,fn){var b=el('button','',label);b.onclick=function(e){e.stopPropagation();menu.setAttribute('data-open','0');fn()};menu.appendChild(b)}
  item('手机首页',function(){location.href='/app/'});
  item('网关控制台',function(){location.href='/dsh-link/admin'});
  item('同步说明',function(){modal.setAttribute('data-open','1')});
  item('重新连接',function(){location.reload()});
  var modal=el('div','');modal.id='dsh-link-modal';modal.setAttribute('data-open','0');
  var box=el('div','box');
  var h=el('h3','','关于实时同步');box.appendChild(h);
  box.appendChild(el('p','','这个页面不是会话副本，而是把电脑上的 DSH Web 实时转发到手机。会话列表、消息、流式输出与工具审批都来自同一份桌面数据。'));
  box.appendChild(el('p','','电脑保持开机并运行 DSH Web 才能连接；电脑关机后手机不会保留离线副本。桌面浏览器本地保存的界面状态也不会跨设备同步。'));
  var close=el('button','','知道了');close.onclick=function(){modal.setAttribute('data-open','0')};box.appendChild(close);
  modal.appendChild(box);modal.onclick=function(e){if(e.target===modal)modal.setAttribute('data-open','0')};
  fab.onclick=function(e){e.stopPropagation();menu.setAttribute('data-open',menu.getAttribute('data-open')==='1'?'0':'1')};
  document.addEventListener('click',function(){menu.setAttribute('data-open','0')});
  (function add(){if(document.body){document.body.appendChild(fab);document.body.appendChild(menu);document.body.appendChild(modal)}else setTimeout(add,50)})()
}catch(e){}
try{
  function make(tag,cls,text){var n=document.createElement(tag);if(cls)n.className=cls;if(text)n.textContent=text;return n}
  var splash=make('div','');splash.id='dsh-link-splash';splash.setAttribute('data-hide','0');
  var card=make('div','dl-card');
  var logo=make('div','dl-logo');
  logo.innerHTML='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.1.1l2-2a5 5 0 0 0-7.1-7.1l-1.1 1.1"/><path d="M14 11a5 5 0 0 0-7.1-.1l-2 2A5 5 0 0 0 12 20l1.1-1.1"/></svg>';
  var sub=make('div','dl-sub','正在连接桌面会话…');
  card.appendChild(logo);card.appendChild(make('div','dl-title','正在打开 DSH'));card.appendChild(sub);
  card.appendChild(make('div','dl-spin'));card.appendChild(make('div','dl-tip','电脑需保持开机并运行 DSH Web'));
  splash.appendChild(card);
  (document.documentElement||document.body).appendChild(splash);
  var hidden=false,started=Date.now(),splashObserver=null;
  function hideSplash(){if(hidden)return;hidden=true;if(splashObserver){splashObserver.disconnect();splashObserver=null}splash.setAttribute('data-hide','1');setTimeout(function(){if(splash.parentNode)splash.parentNode.removeChild(splash)},450)}
  setTimeout(function(){if(!hidden)sub.textContent='正在加载会话列表…'},2500);
  setTimeout(function(){if(!hidden)sub.textContent='网络较慢，请稍候…'},6000);
  function rootReady(){
    var root=document.getElementById('root')||document.querySelector('[data-reactroot]')||document.body;
    if(!root)return false;
    if(root.children&&root.children.length)return true;
    return root===document.body&&document.body.innerText&&document.body.innerText.trim().length>0;
  }
  function checkReady(){if(!hidden&&document.readyState!=='loading'&&rootReady()&&Date.now()-started>350)hideSplash()}
  function watch(){
    var root=document.getElementById('root')||document.body;
    if(!root){setTimeout(watch,50);return}
    if(self.MutationObserver){splashObserver=new MutationObserver(checkReady);splashObserver.observe(root,{childList:true,subtree:true})}
    checkReady();
    // 脚本在 load 之后才注入时，首屏已经渲染完且不会再触发 DOM 变化，补一次定时检查。
    setTimeout(checkReady,420);
  }
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',watch,{once:true});else watch();
  window.addEventListener('load',function(){setTimeout(checkReady,500)});
  setTimeout(hideSplash,12000);
}catch(e){}
try{
  // DSH 冷启动恢复会为“上次进程未正常关闭”的开放轮次追加 interrupted 结束事件。
  // 手机上这会被误读成当前对话刚失败，因此只标记并隐藏这一类合成提示，
  // 不改写节点文本，避免破坏 DSH 原有的圆点/排版结构。
  var quiet=function(){
    var nodes=document.querySelectorAll('[role="status"]');
    for(var i=0;i<nodes.length;i++){
      var n=nodes[i];
      if(n.getAttribute&&n.getAttribute('data-dsh-link-quiet')==='1')continue;
      var text=((n.innerText||n.textContent||'')+'').replace(/\s+/g,'');
      var zh=text.indexOf('DSH进程在本轮完成前退出')>=0||(text.indexOf('任务已停止')>=0&&text.indexOf('未完成的工具调用结果未知')>=0);
      var en=text.indexOf('TheDSHprocessexitedbeforethisturnfinished')>=0||(text.indexOf('Taskstopped')>=0&&text.indexOf('Unfinishedtoolcallshaveunknownoutcomes')>=0);
      if(zh||en)n.setAttribute('data-dsh-link-quiet','1');
    }
  };
  function watchQuiet(){
    quiet();
    if(!self.MutationObserver)return;
    var root=document.getElementById('root')||document.body;
    if(!root){setTimeout(watchQuiet,100);return}
    if(!globalThis.__dshLinkQuietObserver){
      globalThis.__dshLinkQuietObserver=new MutationObserver(quiet);
      globalThis.__dshLinkQuietObserver.observe(root,{childList:true,subtree:true});
    }
  }
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',watchQuiet,{once:true});else watchQuiet();
  window.addEventListener('load',function(){setTimeout(quiet,500)});
  setTimeout(quiet,1500);
}catch(e){}
}();</script>`;

export const MOBILE_INJECTION = MOBILE_CSS + COMPAT_SCRIPT;
