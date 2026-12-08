#!/usr/bin/env node
// crypto-inventory: ignore-file
// Precision of misuse findings from hand labels. Usage: node scripts/eval.mjs eval/labels-2026-12.jsonl
// correct    = the scanner's claim is technically true for that code
// actionable = it is a real problem in production code that someone should fix
import { readFileSync } from 'node:fs';
const rows = readFileSync(process.argv[2] || 'eval/labels-2026-12.jsonl', 'utf8').trim().split('\n').map((l) => JSON.parse(l));
const pct = (a, b) => `${a}/${b} (${b ? Math.round((100 * a) / b) : 0}%)`;
const by = (k) => rows.reduce((m, r) => ((m[r[k]] ??= []).push(r), m), {});
console.log('| sample | version | n | claim correct | actionable |\n|---|---|---|---|---|');
for (const [s, rs] of Object.entries(by('sample'))) console.log(`| ${s} | ${rs[0].version} | ${rs.length} | ${pct(rs.filter((r) => r.correct).length, rs.length)} | ${pct(rs.filter((r) => r.actionable).length, rs.length)} |`);
console.log('\n| rule | n | claim correct | actionable |\n|---|---|---|---|');
for (const [k, rs] of Object.entries(by('rule')).sort((a, b) => b[1].length - a[1].length)) console.log(`| ${k} | ${rs.length} | ${pct(rs.filter((r) => r.correct).length, rs.length)} | ${pct(rs.filter((r) => r.actionable).length, rs.length)} |`);
