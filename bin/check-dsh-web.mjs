#!/usr/bin/env node
// DSH Web 兼容性检查。
//
// DSH 升级会改端口和认证页文案，但浏览器会话签名协议（.credentials.yaml 里的
// secret + authority 绑定的 v1 cookie）通常不变。本脚本用与网关完全相同的识别
// 逻辑扫描本机端口，告诉你三件事：
//   1. 桌面 DSH Web 现在监听在哪个端口；
//   2. 网关当前的识别逻辑能不能认出它（文案怎么变都不影响）；
//   3. 如果认不出，是「没启动」还是「签名协议变了」（后者才需要改代码）。
//
// 用法：
//   node bin/check-dsh-web.mjs [--home <DSH_HOME>] [--port <n>] [--json]
//   npm run check:dsh -- --port 4577
//
// 不输出密钥内容，只读本机端口与凭据文件。

import { homedir } from 'node:os';
import { join } from 'node:path';
import {
  readBrowserSecret, listListeningPorts, probeDesktopWebPort,
} from '../src/desktop-web.js';

function parseArgs(argv) {
  const out = { home: null, port: null, json: false, timeoutMs: 2500, retries: 2 };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--json') out.json = true;
    else if (arg === '--home' && argv[i + 1]) out.home = argv[++i];
    else if (arg === '--port' && argv[i + 1]) out.port = Number(argv[++i]);
    else if (arg === '--timeout' && argv[i + 1]) out.timeoutMs = Number(argv[++i]);
    else if (arg === '--help' || arg === '-h') out.help = true;
  }
  return out;
}

const HELP = `DSH Web 兼容性检查

用法:
  node bin/check-dsh-web.mjs [选项]

选项:
  --home <路径>    DSH 配置目录，默认 $DSH_HOME 或 ${join(homedir(), '.dsh')}
  --port <端口>    只检查指定端口（最快）
  --timeout <毫秒> 单次探测超时，默认 2500
  --json           输出 JSON，便于脚本/自动化使用
  -h, --help       显示帮助

退出码: 0=可识别  1=未识别或协议疑似变化  2=无会话密钥`;

const REASON_TEXT = {
  verified: '凭据签名通过 + HTML 页面，网关可自动识别',
  'auth-rejected': '端口需要认证，但当前密钥签名被拒 —— DSH 可能正在重启，或改了认证协议',
  'non-dsh-challenge': '返回 JSON/纯文本 401，是其它本机服务，不是 DSH Web（已忽略）',
  'no-secret': '未找到会话密钥',
  'not-auth-required': '裸请求无需认证（不是 DSH Web 未登录态）',
  'not-dsh-page': '签名通过但返回的不是 HTML 页面',
};

function reasonText(reason) {
  if (REASON_TEXT[reason]) return REASON_TEXT[reason];
  if (String(reason || '').startsWith('error:')) return `连接失败（${reason.slice(6)}）`;
  return reason || '未知原因';
}

async function probePorts(ports, secret, timeoutMs, retries) {
  const results = [];
  for (let i = 0; i < ports.length; i += 12) {
    const batch = ports.slice(i, i + 12);
    results.push(...await Promise.all(batch.map((p) => probeDesktopWebPort(p, secret, { timeoutMs, retries }))));
  }
  return results;
}

function humanReport({ home, secret, candidates, results, found, suspicious, conclusion }) {
  console.log('DSH Web 兼容性检查');
  console.log('='.repeat(52));
  console.log(`DSH 配置目录 : ${home}`);
  console.log(`会话密钥     : ${secret ? `可用（${secret.length} 字节）` : '未找到'}`);
  console.log(`候选端口     : ${candidates.length} 个`);
  console.log('');

  if (found) {
    console.log(`[命中] ${found.authority}`);
    console.log(`  裸请求      : ${found.bareStatus}${found.challenge ? `  (提示: ${found.challenge})` : ''}`);
    console.log(`  签名后      : ${found.authedStatus}${found.title ? `  (标题: ${found.title})` : ''}`);
    console.log(`  判定        : ${reasonText(found.reason)}`);
    console.log('  文案依赖    : 无 —— DSH 升级改认证文案/标题不影响识别');
  } else if (suspicious.length) {
    console.log('[未识别] 以下端口需要认证，但拒绝当前密钥签名：');
    for (const item of suspicious) {
      console.log(`  :${item.port}  裸=${item.bareStatus} 签名后=${item.authedStatus}`);
    }
    console.log('');
    console.log('常见原因是 DSH 正在重启、凭据尚未写完，或确实改了 cookie 协议。');
    console.log('网关会自动重读凭据并快速重试；若持续失败，才需要更新 src/desktop-web.js 的 signDesktopCookie。');
  } else {
    console.log('[未识别] 本机没有发现桌面 DSH Web。');
    const actionable = results.filter((r) => r.reason !== 'not-auth-required' && r.reason !== 'verified');
    if (actionable.length) {
      for (const item of actionable.slice(0, 8)) {
        console.log(`  :${item.port}  ${reasonText(item.reason)}`);
      }
    }
    console.log('');
    console.log('请确认桌面 DSH 正在运行、其 Web 服务已启动；若刚升级过 DSH，');
    console.log('可用 --port <端口> 单独检查，或查看上面的具体失败原因。');
  }

  console.log('');
  const conclusionLine = {
    compatible: '结论：兼容。网关会自动跟随新的端口与文案，无需改代码。',
    'protocol-changed': '结论：签名被拒且重试无效，可能是认证协议变化（或 DSH 尚未就绪）。',
    'not-running': '结论：未发现桌面 DSH Web，请先确认它已启动。',
    'no-secret': '结论：缺少会话密钥，请检查 DSH 配置目录。',
  }[conclusion];
  console.log(conclusionLine || `结论：${conclusion}`);
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) { console.log(HELP); return; }

  const home = args.home || process.env.DSH_HOME || join(homedir(), '.dsh');
  const secret = await readBrowserSecret(home).catch(() => null);

  let candidates = [];
  if (Number.isInteger(args.port) && args.port > 0 && args.port < 65536) {
    candidates = [args.port];
  } else if (!secret) {
    candidates = [];
  } else {
    candidates = await listListeningPorts();
  }

  const results = secret ? await probePorts(candidates, secret, args.timeoutMs, args.retries) : [];
  const found = results.find((r) => r.verified) || null;
  const suspicious = results.filter((r) => r.reason === 'auth-rejected');

  let conclusion = 'not-running';
  if (!secret) conclusion = 'no-secret';
  else if (found) conclusion = 'compatible';
  else if (suspicious.length) conclusion = 'protocol-changed';

  if (args.json) {
    console.log(JSON.stringify({
      home,
      secretAvailable: !!secret,
      candidates: candidates.length,
      found: found ? {
        port: found.port, authority: found.authority, bareStatus: found.bareStatus,
        authedStatus: found.authedStatus, title: found.title, challenge: found.challenge,
      } : null,
      suspicious: suspicious.map((r) => ({
        port: r.port, bareStatus: r.bareStatus, authedStatus: r.authedStatus,
      })),
      results: results.map((r) => ({
        port: r.port, bareStatus: r.bareStatus, authedStatus: r.authedStatus,
        reason: r.reason, title: r.title,
      })),
      conclusion,
    }, null, 2));
  } else {
    humanReport({ home, secret, candidates, results, found, suspicious, conclusion });
  }

  process.exitCode = conclusion === 'compatible' ? 0 : conclusion === 'no-secret' ? 2 : 1;
}

main().catch((err) => {
  console.error(`检查失败: ${err?.message || String(err)}`);
  process.exitCode = 2;
});
