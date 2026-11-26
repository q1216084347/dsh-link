// 合并 DSH profile 的 cordis.patch.yml：以 desktop 配置为准，保留 web profile 独有的 patch 条目。
// patch 是顶层 YAML 数组，条目以行首 `- id:` 开始，因此按条目切块即可安全合并，
// 不需要引入 YAML 依赖，也不会改动条目内部的多行文本。

function splitEntries(text) {
  const lines = String(text ?? '').split(/\r?\n/);
  const header = [];
  const entries = [];
  let current = null;
  for (const line of lines) {
    const match = line.match(/^- id:\s*(.*)$/);
    if (match) {
      if (current) entries.push(current);
      current = { id: match[1].trim(), lines: [line] };
    } else if (current) {
      current.lines.push(line);
    } else {
      header.push(line);
    }
  }
  if (current) entries.push(current);
  return { header, entries };
}

export function mergePatchEntries(desktopText, webText) {
  const base = splitEntries(desktopText);
  const extra = splitEntries(webText);
  const known = new Set(base.entries.map((entry) => entry.id));
  const additions = extra.entries.filter((entry) => !known.has(entry.id));
  if (!additions.length) return String(desktopText ?? '');

  const lines = [...base.header, ...base.entries.flatMap((entry) => entry.lines)];
  // 只在条目之间规整分隔空行，绝不全局折叠连续空行：
  // YAML 的 | / > 块标量内部可能合法地包含多个空行，折叠会静默改写配置内容。
  while (lines.length && lines[lines.length - 1].trim() === '') lines.pop();
  for (const entry of additions) {
    const block = entry.lines.slice();
    while (block.length && block[block.length - 1].trim() === '') block.pop();
    lines.push('', ...block);
  }
  return `${lines.join('\n').trimEnd()}\n`;
}
