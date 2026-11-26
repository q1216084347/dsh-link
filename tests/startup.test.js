import test from 'node:test';
import assert from 'node:assert/strict';

import { mergePatchEntries } from '../bin/merge-patch.mjs';

test('desktop patch stays authoritative while web-only entries survive', () => {
  const desktop = [
    '# header',
    '- id: agent-default-model',
    '  config:',
    '    model: desktop-model',
    '- id: agency-agents',
    '  config:',
    '    enabled: [a]',
    '',
  ].join('\n');
  const web = [
    '# header',
    '- id: agent-default-model',
    '  config:',
    '    model: old-web-model',
    '- id: welcome-notice',
    '  config:',
    '    version: 7',
    '',
  ].join('\n');

  const merged = mergePatchEntries(desktop, web);
  assert.match(merged, /model: desktop-model/);
  assert.doesNotMatch(merged, /old-web-model/);
  assert.match(merged, /- id: welcome-notice/);
  assert.match(merged, /version: 7/);
  assert.equal((merged.match(/^- id:/gm) || []).length, 3);
});

test('merge does not collapse blank lines inside YAML block scalars', () => {
  const blockScalar = '  prompt: |\n    line one\n\n\n    line after blanks';
  const desktop = `- id: prompt-entry\n${blockScalar}\n`;
  const web = `${desktop}- id: web-only\n  config:\n    x: 1\n`;
  const merged = mergePatchEntries(desktop, web);
  assert.ok(merged.includes(blockScalar), 'block scalar content must be preserved verbatim');
  assert.match(merged, /- id: web-only/);
});

test('identical web patch needs no merge', () => {
  const text = '- id: only\n  config:\n    x: 1\n';
  assert.equal(mergePatchEntries(text, text), text);
});
