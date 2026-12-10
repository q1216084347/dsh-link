// 独立运行模式：不装 DSH 插件也能把网关跑起来（例如只做转发/调试）。

import { createDshLinkService } from './service.js';
import { dshHome } from './core.js';

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith('--')) { out._.push(arg); continue; }
    const key = arg.slice(2);
    const next = argv[i + 1];
    if (next === undefined || next.startsWith('--')) out[key] = true;
    else { out[key] = next; i += 1; }
  }
  return out;
}

export async function runCli(argv = process.argv.slice(2)) {
  const args = parseArgs(argv);
  const service = createDshLinkService({
    home: args.home || dshHome(),
    port: args.port ? Number(args.port) : undefined,
    dshPort: args['dsh-port'] ? Number(args['dsh-port']) : 3080,
    host: args.host || '0.0.0.0',
    // 启动 token 只从环境变量读取，避免出现在进程参数中被本机其他用户看到。
    // 桌面直连模式改用持久密钥签发 cookie，绝不携带 web profile 的一次性 token，
    // 否则桌面 DSH 重启后旧 token 会让登录回跳变成 303/401 循环。
    launchToken: args.desktop ? () => '' : () => String(process.env.DSH_LAUNCH_TOKEN || ''),
    desktop: !!args.desktop,
    log: (msg) => console.log(`[dsh-link] ${msg}`),
  });

  if (args['no-lan-auth']) service.settings.setLanAuthEnabled(false);
  if (args['no-lan']) service.settings.setLanEnabled(false);
  if (args['tunnel-mode']) service.settings.setTunnelMode(args['tunnel-mode']);
  if (args.hostname) service.settings.setTunnelHostname(args.hostname);
  // Tunnel Token 是长期凭据，禁止走进程参数；只能通过本机控制台/RPC 配置。

  await service.start();
  const s = await service.status();
  console.log('');
  console.log('DSH Link 已启动');
  console.log(`  同步模式: ${s.dshMode === 'desktop' ? '桌面 DSH 直连（实时跟随进行中的对话）' : 'web profile 代理'}`);
  console.log(`  上游端口: ${s.dshPort}${s.dshMode === 'desktop' && !s.desktopReady ? '（尚未发现桌面进程，等待重试）' : ''}`);
  console.log(`  网关地址: http://127.0.0.1:${s.proxyPort}`);
  console.log(`  控制台:   http://127.0.0.1:${s.proxyPort}/dsh-link/admin`);
  console.log(`  局域网:   ${s.lanUrl || '未检测到'}`);
  // 密码只在控制台完整展示，终端日志（可能被重定向到文件）只提示已生成。
  console.log(`  局域网密码: 已自动生成，请在控制台查看`);
  console.log(`  公网密码:   已自动生成，请在控制台查看`);
  if (s.tunnel.url) console.log(`  公网地址:   ${s.publicUrl}`);
  console.log('');
  console.log('手机扫码请用控制台页面；按 Ctrl+C 停止。');

  if (args.public || args['tunnel-mode'] === 'named') {
    await service.tunnel.start({ mode: args['tunnel-mode'] || 'quick' });
    const t = await service.status();
    console.log(`公网地址: ${t.publicUrl || t.tunnel.error || '等待注册…'}`);
  }

  const stop = async () => {
    console.log('\n[dsh-link] stopping…');
    await service.dispose();
    process.exit(0);
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
  return service;
}
