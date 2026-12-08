#!/usr/bin/env node
// crypto-inventory: ignore-file
// How well does --triage agree with the hand labels? Needs ANTHROPIC_API_KEY and local clones.
// Usage: node scripts/eval-triage.mjs eval/labels-2026-12.jsonl <dir-with-clones> [model]
//   clones are expected at <dir>/<owner>__<repo> (as made by the 100-repo experiment)
// Verdict "confirmed" is compared with label "actionable"; "false-positive" with not actionable.
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { triageFinding } from '../src/llm.js';

const [, , labelsFile = 'eval/labels-2026-12.jsonl', reposDir, model] = process.argv;
if (!reposDir || !process.env.ANTHROPIC_API_KEY) { console.error('usage: ANTHROPIC_API_KEY=... node scripts/eval-triage.mjs <labels.jsonl> <repos-dir> [model]'); process.exit(1); }
const rows = readFileSync(labelsFile, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
const m = { tp: 0, fp: 0, tn: 0, fn: 0, review: 0, skipped: 0 };
for (const r of rows) {
  const root = join(reposDir, r.repo.replace('/', '__'));
  if (!existsSync(join(root, r.file))) { m.skipped++; continue; }
  const t = await triageFinding(root, { file: r.file, line: r.line, tier: r.tier, kind: 'misuse', algorithm: r.rule, detail: '', note: r.note, context: 'code' }, { model });
  if (t.verdict === 'needs-review') m.review++;
  else if (t.verdict === 'confirmed') r.actionable ? m.tp++ : m.fp++;
  else r.actionable ? m.fn++ : m.tn++;
  process.stderr.write(`${r.repo}/${r.file}:${r.line} ${r.rule} label=${r.actionable ? 'actionable' : 'noise'} verdict=${t.verdict}\n`);
}
const p = m.tp / Math.max(1, m.tp + m.fp), rc = m.tp / Math.max(1, m.tp + m.fn);
console.log(JSON.stringify({ ...m, precision: +p.toFixed(2), recall: +rc.toFixed(2), noiseFiltered: +(m.tn / Math.max(1, m.tn + m.fp)).toFixed(2) }, null, 2));
