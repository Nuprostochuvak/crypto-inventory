#!/usr/bin/env node
// crypto-inventory: ignore-file
// Aggregates web-scan JSONL into a Markdown summary. Usage: node scripts/web-scan-aggregate.mjs in.jsonl > summary.md
import { readFileSync } from 'node:fs';
const rows = readFileSync(process.argv[2], 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
const ok = rows.filter((r) => r.ok);
const pct = (a, b) => (b ? ((100 * a) / b).toFixed(1) : '0') + '%';
const count = (arr, key) => Object.entries(arr.reduce((m, x) => { const k = key(x); m[k] = (m[k] || 0) + 1; return m; }, {})).sort((a, b) => b[1] - a[1]);
const p256 = ok.filter((r) => r.p256Ca.length);
const trusted = ok.filter((r) => r.authorized);
const p256Trusted = p256.filter((r) => r.authorized);
const pqYes = ok.filter((r) => r.pq === true), pqNo = ok.filter((r) => r.pq === false);
const bands = [[1, 100], [101, 1000], [1001, 10000]].filter(([a]) => rows.some((r) => r.rank >= a));
let md = `# Web scan: P-256 CA keys and hybrid post-quantum key exchange\n\n`;
md += `- Domains: ${rows.length}; reachable over TLS on 443 (apex or www): ${ok.length}; chain trusted by Node's CA store: ${trusted.length}\n`;
md += `- **Chain contains a P-256 CA key** (Chrome distrust from 2027-03-15): **${p256.length}/${ok.length} (${pct(p256.length, ok.length)})**; among trusted chains: ${p256Trusted.length}/${trusted.length} (${pct(p256Trusted.length, trusted.length)})\n`;
md += `- **Accepts hybrid X25519MLKEM768**: **${pqYes.length}/${ok.length} (${pct(pqYes.length, ok.length)})**; refused: ${pqNo.length}; untestable: ${ok.length - pqYes.length - pqNo.length}\n`;
md += `- Both problems (P-256 CA and no hybrid): ${ok.filter((r) => r.p256Ca.length && r.pq === false).length}\n\n`;
md += `## By rank band\n\n| ranks | reachable | P-256 CA in chain | hybrid PQ |\n|---|---|---|---|\n`;
for (const [a, b] of bands) { const s = ok.filter((r) => r.rank >= a && r.rank <= b); md += `| ${a}-${b} | ${s.length} | ${pct(s.filter((r) => r.p256Ca.length).length, s.length)} | ${pct(s.filter((r) => r.pq).length, s.length)} |\n`; }
md += `\n## Which P-256 CAs (by intermediate/root CN, sites)\n\n| CA | org | sites |\n|---|---|---|\n`;
const cas = count(p256.flatMap((r) => r.chain.filter((c) => c.ca && c.curve === 'P-256').map((c) => `${c.cn}|${c.org}`)), (x) => x);
for (const [k, n] of cas.slice(0, 25)) { const [c, o] = k.split('|'); md += `| ${c} | ${o} | ${n} |\n`; }
md += `\n## Leaf key types\n\n| leaf key | sites |\n|---|---|\n`;
for (const [k, n] of count(ok, (r) => { const l = r.chain[0]; return l ? (l.curve || `${l.alg}-${l.bits}`) : '?'; }).slice(0, 10)) md += `| ${k} | ${n} |\n`;
md += `\n## Issuing CA of the leaf (top 15)\n\n| issuer org | sites | of them P-256 CA | hybrid PQ |\n|---|---|---|---|\n`;
for (const [k, n] of count(ok, (r) => (r.chain[0] && r.chain[0].issuerOrg) || '?').slice(0, 15)) {
  const s = ok.filter((r) => ((r.chain[0] && r.chain[0].issuerOrg) || '?') === k);
  md += `| ${k} | ${n} | ${s.filter((r) => r.p256Ca.length).length} | ${s.filter((r) => r.pq).length} |\n`;
}
md += `\n## Errors\n\n| error | domains |\n|---|---|\n`;
for (const [k, n] of count(rows.filter((r) => !r.ok), (r) => r.error).slice(0, 10)) md += `| ${k} | ${n} |\n`;
process.stdout.write(md);
