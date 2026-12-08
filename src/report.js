// crypto-inventory: ignore-file
// Output formats: terminal table, JSON, Markdown.
import { TIERS, TIER_NOTES } from './tiers.js';

const loc = (f) => (f.line ? `${f.file}:${f.line}` : f.file);
const clip = (s, n) => { s = String(s ?? ''); return s.length > n ? s.slice(0, n - 1) + '…' : s; };

export function toTable(result, { color = false } = {}) {
  const C = { 'secret-exposure': 31, legacy: 31, 'watch-ecc': 33, 'ok-for-now': 32, 'pq-hybrid': 36, 'pq-other': 36, info: 90 };
  const paint = (t, s) => (color ? `\x1b[${C[t]}m${s}\x1b[0m` : s);
  const rows = result.findings.map((f) => [f.tier + (f.new ? '*' : ''), f.kind, f.algorithm, clip(f.detail, 28), clip(loc(f), 48), f.context || '', clip((f.triage ? `[${f.triage.verdict}] ` : '') + f.note, 60)]);
  const head = ['TIER', 'KIND', 'ALGORITHM', 'DETAIL', 'LOCATION', 'CTX', 'NOTE'];
  const w = head.map((h, i) => Math.max(h.length, ...rows.map((r) => r[i].length)));
  const fmt = (r) => r.map((c, i) => c.padEnd(w[i])).join('  ').trimEnd();
  const lines = [fmt(head), w.map((n) => '-'.repeat(n)).join('  ')];
  for (const r of rows) lines.push(paint(r[0], fmt(r)));
  lines.push('', `Scanned ${result.files} files, ${result.findings.length} findings: ` + TIERS.map((t) => `${t}=${result.summary[t]}`).join(' '));
  if (result.byContext) lines.push('By path: ' + Object.entries(result.byContext).map(([k, v]) => `${k}=${v}`).join(' '));
  if (result.newSummary) lines.push('New vs baseline (marked *): ' + TIERS.map((t) => `${t}=${result.newSummary[t]}`).join(' '));
  if (result.errors && result.errors.length) lines.push(`Detector errors: ${result.errors.length} (see --json).`);
  if (result.skipped.length) lines.push(`Skipped ${result.skipped.length} files (too large, unreadable or symlink outside root).`);
  return lines.join('\n') + '\n';
}

export function toJSON(result) {
  return JSON.stringify({ tool: 'crypto-inventory', generatedAt: new Date().toISOString(), ...result }, null, 2) + '\n';
}

const mdCell = (s) => String(s ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');

export function toMarkdown(result, { title = 'Crypto inventory report' } = {}) {
  const s = result.summary;
  const out = [
    `# ${title}`, '',
    `Scanned \`${result.root}\`: ${result.files} files, ${result.findings.length} findings. Generated ${new Date().toISOString().slice(0, 10)} by crypto-inventory.`, '',
    '## Summary', '', '| Tier | Count | Meaning |', '|---|---:|---|',
    ...TIERS.map((t) => `| ${t} | ${s[t]} | ${TIER_NOTES[t]} |`), '',
    '## Findings', '', '| Tier | Kind | Algorithm | Detail | Location | Path | Note |', '|---|---|---|---|---|---|---|',
    ...result.findings.map((f) => `| ${f.tier}${f.new ? ' (new)' : ''} | ${f.kind} | ${mdCell(f.algorithm)} | ${mdCell(f.detail)} | \`${mdCell(loc(f))}\` | ${f.context || ''} | ${mdCell(f.note)} |`), '',
  ];
  if (result.skipped.length) {
    out.push('## Skipped', '', ...result.skipped.map((x) => `- \`${x.file}\`: ${x.reason}`), '');
  }
  out.push(
    '## What to do this week', '',
    '1. **Inventory.** Keep this report; re-run it in CI so new keys, certs and algorithm choices show up in review. Extend it with what a file scan cannot see (HSMs, cloud KMS, vendor appliances, partner integrations).',
    '2. **Turn on hybrid key exchange where supported.** TLS: add `X25519MLKEM768` to the group list (OpenSSL 3.5+, BoringSSL, recent Go/Node). SSH: prefer `mlkem768x25519-sha256` (OpenSSH 9.9+) or `sntrup761x25519-sha512` (9.0+).',
    '3. **Rank keys by data shelf life.** Key exchange protecting data that must stay secret for years ("harvest now, decrypt later") goes first; short-lived signatures and session tokens can follow.',
    '4. **Make algorithm swaps a config change.** Move algorithm names, curves and key sizes out of code into config, support key rotation and multiple accepted algorithms (e.g. JWKS with several keys), so a future swap is a deploy, not a rewrite.',
    '5. **Fix the boring stuff first.** Rotate any committed private keys (`secret-exposure`) and remove `legacy` crypto (RSA < 2048, SHA-1, TLS < 1.2): those are real risks today, independent of any ECC news.', '',
    '_Heuristic scan. Findings can be false positives or miss things; this is not a security guarantee._', '',
  );
  return out.join('\n');
}
