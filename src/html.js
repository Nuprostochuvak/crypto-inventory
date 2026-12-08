// crypto-inventory: ignore-file
// Self-contained HTML report with a readiness score. No external assets, no key material.
import { TIERS, TIER_NOTES, TIER_SOURCES } from './tiers.js';

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const PROD = new Set(['code', 'live', undefined]);

/**
 * Readiness score, 0-100, from production findings only (code and live; tests, docs, vendor ignored):
 * start at 100; -15 per exposed secret (max -45); -5 per legacy finding (max -30);
 * -0.5 per watch-ecc finding (max -20); +10 if hybrid post-quantum key exchange is present, else -5.
 */
export function readiness(findings) {
  const prod = findings.filter((f) => PROD.has(f.context));
  const n = (t) => prod.filter((f) => f.tier === t).length;
  const parts = {
    secrets: -Math.min(45, 15 * n('secret-exposure')),
    legacy: -Math.min(30, 5 * n('legacy')),
    ecc: -Math.min(20, 0.5 * n('watch-ecc')),
    hybrid: n('pq-hybrid') ? 10 : -5,
  };
  const score = Math.max(0, Math.min(100, Math.round(100 + Object.values(parts).reduce((a, b) => a + b, 0))));
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  return { score, grade, parts };
}

const COLORS = { 'secret-exposure': '#dc2626', legacy: '#ea580c', 'watch-ecc': '#ca8a04', 'ok-for-now': '#16a34a', 'pq-hybrid': '#0891b2', 'pq-other': '#0e7490', info: '#6b7280' };

export function toHtml(result) {
  const { score, grade, parts } = readiness(result.findings);
  const counts = TIERS.map((t) => [t, result.findings.filter((f) => f.tier === t).length]);
  const max = Math.max(1, ...counts.map(([, c]) => c));
  const rows = result.findings.slice(0, 2000).map((f) => `<tr data-tier="${f.tier}" data-ctx="${esc(f.context || 'code')}"><td><span class="pill" style="background:${COLORS[f.tier]}">${f.tier}</span></td><td>${esc(f.kind)}</td><td>${esc(f.algorithm)}</td><td>${esc(f.detail)}</td><td class="mono">${esc(f.file)}${f.line ? ':' + f.line : ''}</td><td>${esc(f.context || '')}</td><td>${esc(f.note)}${f.triage ? `<div class="tri">LLM triage: <b>${esc(f.triage.verdict)}</b> — ${esc(f.triage.reason)}</div>` : ''}</td></tr>`).join('\n');
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>crypto-inventory report</title><style>
body{font:14px/1.45 system-ui,sans-serif;margin:0;background:#0b0f17;color:#e5e7eb}main{max-width:1200px;margin:0 auto;padding:28px}
h1{font-size:26px;margin:0 0 4px}.muted{color:#9ca3af}.grid{display:grid;grid-template-columns:260px 1fr;gap:20px;margin:22px 0}
.card{background:#111827;border:1px solid #1f2937;border-radius:14px;padding:18px}.score{font-size:64px;font-weight:800;line-height:1}
.grade{font-size:22px;font-weight:700;margin-left:6px}.bar{display:flex;align-items:center;gap:10px;margin:6px 0}.bar span:first-child{width:120px}
.bar i{display:block;height:12px;border-radius:6px}.pill{color:#fff;border-radius:999px;padding:1px 8px;font-size:12px;white-space:nowrap}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #1f2937;vertical-align:top}
.mono{font-family:ui-monospace,monospace;word-break:break-all}.tri{margin-top:4px;color:#a5b4fc}label{margin-right:10px;white-space:nowrap}
dl{display:grid;grid-template-columns:140px 1fr;gap:4px 10px;margin:0}dt{color:#9ca3af}</style></head><body><main>
<h1>Crypto inventory</h1><div class="muted">${esc(result.root)} · ${result.files} files · ${result.findings.length} findings${result.suppressed?.length ? ` · ${result.suppressed.length} suppressed inline` : ''}</div>
<div class="grid"><div class="card"><div class="muted">Readiness</div><div><span class="score">${score}</span><span class="grade">${grade}</span></div>
<dl style="margin-top:12px"><dt>secrets</dt><dd>${parts.secrets}</dd><dt>legacy</dt><dd>${parts.legacy}</dd><dt>watch-ecc</dt><dd>${parts.ecc}</dd><dt>hybrid PQ</dt><dd>${parts.hybrid > 0 ? '+' : ''}${parts.hybrid}</dd></dl>
<p class="muted" style="font-size:12px">Production findings only (code and live). Tests, docs, examples and vendored code do not count.</p></div>
<div class="card">${counts.map(([t, c]) => `<div class="bar"><span>${t}</span><i style="width:${Math.round((c / max) * 70)}%;background:${COLORS[t]}"></i><b>${c}</b></div>`).join('')}</div></div>
<div class="card" style="margin-bottom:20px"><dl>${TIERS.map((t) => `<dt>${t}</dt><dd>${esc(TIER_NOTES[t])} <span class="muted">Source: ${esc(TIER_SOURCES[t])}</span></dd>`).join('')}</dl></div>
<div class="card"><div style="margin-bottom:10px">${TIERS.map((t) => `<label><input type="checkbox" data-t="${t}" checked> ${t}</label>`).join('')}<label><input type="checkbox" id="prod"> production only</label></div>
<table><thead><tr><th>Tier</th><th>Kind</th><th>Algorithm</th><th>Detail</th><th>Location</th><th>Path</th><th>Note</th></tr></thead><tbody>${rows}</tbody></table>
${result.findings.length > 2000 ? `<p class="muted">First 2,000 of ${result.findings.length} findings; use --json for all.</p>` : ''}</div>
<p class="muted">Generated by crypto-inventory. Contains algorithm names, sizes, paths and public fingerprints only, never key material.</p></main>
<script>const f=()=>{const on=new Set([...document.querySelectorAll('[data-t]')].filter(c=>c.checked).map(c=>c.dataset.t));const p=document.getElementById('prod').checked;
document.querySelectorAll('tbody tr').forEach(r=>{r.style.display=on.has(r.dataset.tier)&&(!p||r.dataset.ctx==='code'||r.dataset.ctx==='live')?'':'none'})};document.querySelectorAll('input').forEach(i=>i.onchange=f);</script></body></html>
`;
}
