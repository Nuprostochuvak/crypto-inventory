// crypto-inventory: ignore-file
// Optional LLM layer: triage of high-severity findings and fix suggestions.
//
// Design follows the evidence on LLM crypto-misuse detection: free-form "find bugs" prompts
// produce many false positives, while a narrow question set plus a self-check pass is reliable.
// So the static scanner proposes candidates and the model only answers fixed questions about
// one finding at a time, then re-checks its own answer against the code.
//
// Privacy: the code sent to the model is redacted first (PEM bodies, long base64/hex runs and
// string literals on secret-bearing lines are replaced). Key material never leaves the machine.
// Needs ANTHROPIC_API_KEY. ANTHROPIC_BASE_URL can point at a compatible endpoint or a mock.
import { readFileSync, writeFileSync, mkdtempSync, rmSync, mkdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { scanFile } from './scan.js';

export const DEFAULT_MODEL = process.env.CRYPTO_INVENTORY_MODEL || 'claude-sonnet-5-5';
const TRIAGE_TIERS = new Set(['secret-exposure', 'legacy']);

// ---------- redaction ----------
const PEM = /(-----BEGIN [A-Z0-9 ]+-----)[\s\S]*?(-----END [A-Z0-9 ]+-----)/g;
const LONG_B64 = /[A-Za-z0-9+/_-]{40,}={0,2}/g;
const LONG_HEX = /\b[0-9a-fA-F]{32,}\b/g;
const SECRETY = /secret|password|passwd|pwd|token|api[_-]?key|private|jwt\.(sign|verify|encode|decode)|client_secret/i;
const STRING_LIT = /(['"`])(?:\\.|(?!\1).)*\1/g;

export function redact(text) {
  return text
    .replace(PEM, '$1\n<redacted key material>\n$2')
    .split('\n')
    .map((l) => (SECRETY.test(l) ? l.replace(STRING_LIT, (s) => (s.length > 2 ? `${s[0]}<redacted>${s[0]}` : s)) : l))
    .join('\n')
    .replace(LONG_B64, '<redacted-base64>')
    .replace(LONG_HEX, '<redacted-hex>');
}

/** ±radius lines around the finding, numbered, redacted. */
export function contextFor(root, f, radius = 30) {
  let text;
  try { text = readFileSync(join(root, f.file), 'utf8'); } catch { return null; }
  if (text.includes('\0')) return null;
  const lines = redact(text).split('\n');
  const at = Math.max(1, f.line || 1);
  const from = Math.max(1, at - radius), to = Math.min(lines.length, at + radius);
  return lines.slice(from - 1, to).map((l, i) => `${String(from + i).padStart(5)}${from + i === at ? '>' : ' '} ${l.slice(0, 400)}`).join('\n');
}

// ---------- API ----------
export async function callModel(messages, { model = DEFAULT_MODEL, maxTokens = 1200, system } = {}) {
  const key = process.env.ANTHROPIC_API_KEY;
  if (!key) throw new Error('ANTHROPIC_API_KEY is not set');
  const base = (process.env.ANTHROPIC_BASE_URL || 'https://api.anthropic.com').replace(/\/+$/, '');
  const r = await fetch(`${base}/v1/messages`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': key, 'anthropic-version': '2023-06-01' },
    body: JSON.stringify({ model, max_tokens: maxTokens, system, messages }),
  });
  if (!r.ok) throw new Error(`model API ${r.status}: ${(await r.text()).slice(0, 200)}`);
  const j = await r.json();
  return (j.content || []).filter((c) => c.type === 'text').map((c) => c.text).join('');
}

export function parseJson(text) {
  const m = String(text).match(/\{[\s\S]*\}/);
  if (!m) throw new Error('no JSON in model answer');
  return JSON.parse(m[0]);
}

// ---------- triage ----------
const SYSTEM = `You review one finding from a static cryptography scanner. You answer only from the code shown.
If the code does not show something, say "unknown" instead of guessing. Secrets in the code were redacted on purpose.`;

const QUESTIONS = `Answer these questions about the finding, in order:
1. context: is this production code, test/fixture/example code, documentation, or generated/vendored code?
2. real: is the flagged item real (a real key, a real misuse that executes) or a placeholder, dummy value, or dead code?
3. reachable: is the flagged code path used at runtime in production, as far as the code shows?
4. protects: what does this cryptography protect here (tokens, TLS, stored passwords, files, nothing)?
5. correct: is the scanner's claim technically correct for this code?
Then give a verdict:
- "confirmed": correct, real and in production code
- "false-positive": the claim is wrong, or the item is a placeholder/test/dead code
- "needs-review": the code shown is not enough to decide
Reply with JSON only: {"context":"...","real":"...","reachable":"...","protects":"...","correct":"...","verdict":"confirmed|false-positive|needs-review","reason":"one sentence","fix":"one sentence, or empty"}`;

const SELF_CHECK = `Re-check your answer against the code line by line. Correct any claim the code does not support
(be especially careful with "false-positive": only use it if the code clearly shows a test, placeholder or wrong claim).
Reply with the final JSON only, same shape.`;

const describe = (f) => `Finding: tier=${f.tier} kind=${f.kind} algorithm=${f.algorithm} detail=${f.detail}
Location: ${f.file}:${f.line} (path context: ${f.context || 'code'})
Scanner note: ${f.note}`;

export async function triageFinding(root, f, opts = {}) {
  const ctx = contextFor(root, f);
  if (!ctx) return { verdict: 'needs-review', reason: 'source not readable as text', model: null };
  const first = [{ role: 'user', content: `${describe(f)}\n\nCode (line ${f.line} marked with >):\n${ctx}\n\n${QUESTIONS}` }];
  const a1 = await callModel(first, { ...opts, system: SYSTEM });
  let ans = parseJson(a1);
  if (!opts.fast) {
    const a2 = await callModel([...first, { role: 'assistant', content: a1 }, { role: 'user', content: SELF_CHECK }], { ...opts, system: SYSTEM });
    try { ans = parseJson(a2); } catch { /* keep first answer */ }
  }
  const verdict = ['confirmed', 'false-positive', 'needs-review'].includes(ans.verdict) ? ans.verdict : 'needs-review';
  return { verdict, reason: String(ans.reason || '').slice(0, 300), fix: String(ans.fix || '').slice(0, 300), context: ans.context, model: opts.model || DEFAULT_MODEL };
}

/** Triage the high-severity findings (secret-exposure, legacy) in production code; mutates f.triage. */
export async function triage(root, findings, { limit = 50, all = false, ...opts } = {}) {
  const todo = findings.filter((f) => (all || TRIAGE_TIERS.has(f.tier)) && (f.context === 'code' || !f.context) && f.line).slice(0, limit);
  for (const f of todo) {
    try { f.triage = await triageFinding(root, f, opts); }
    catch (e) { f.triage = { verdict: 'needs-review', reason: `triage failed: ${String(e.message).slice(0, 120)}`, model: null }; }
  }
  return todo.length;
}

// ---------- fixes ----------
const FIX_PROMPT = `Propose the smallest code change that fixes this finding without changing behaviour otherwise.
Do not invent values you cannot see (for example a key); prefer reading them from configuration.
Reply with JSON only: {"start": <first line number to replace>, "end": <last line number to replace>,
"replacement": "<new text for those lines, exact, with original indentation>", "explanation": "one sentence", "breaking": "what could break, or empty"}`;

/** Unified diff for replacing lines [start, end] (1-based) of a file. */
export function unifiedDiff(path, oldText, start, end, replacement) {
  const a = oldText.replace(/\n$/, '').split('\n'); const ctx = 3;
  const from = Math.max(1, start - ctx), to = Math.min(a.length, end + ctx);
  const before = a.slice(from - 1, start - 1), removed = a.slice(start - 1, end), after = a.slice(end, to);
  const added = replacement.replace(/\n$/, '').split('\n');
  const hunk = [...before.map((l) => ' ' + l), ...removed.map((l) => '-' + l), ...added.map((l) => '+' + l), ...after.map((l) => ' ' + l)];
  const oldLen = before.length + removed.length + after.length, newLen = before.length + added.length + after.length;
  return `--- a/${path}\n+++ b/${path}\n@@ -${from},${oldLen} +${from},${newLen} @@\n${hunk.join('\n')}\n`;
}

/** Deterministic fixes that need no model. Returns { start, end, replacement, explanation } or null. */
export function deterministicFix(text, f) {
  const lines = text.split('\n');
  const l = lines[f.line - 1] || '';
  // Go CurvePreferences without a hybrid group: put X25519MLKEM768 first.
  if (/go tls\.Config CurvePreferences/.test(f.note) && f.tier !== 'pq-hybrid' && /\[\]\s*(?:tls\.)?CurveID\s*\{/.test(l)) {
    const prefix = /tls\.CurveID/.test(l) ? 'tls.' : '';
    return { start: f.line, end: f.line, replacement: l.replace(/(\[\]\s*(?:tls\.)?CurveID\s*\{)\s*/, `$1${prefix}X25519MLKEM768, `), explanation: 'add the hybrid post-quantum group first; classical groups stay as fallback', breaking: 'needs Go 1.24+' };
  }
  return null;
}

/** Check a candidate fix: the finding must disappear and no new secret-exposure/legacy finding may appear. */
export function validateFix(file, oldText, fix, f) {
  const a = oldText.split('\n');
  const next = [...a.slice(0, fix.start - 1), ...fix.replacement.replace(/\n$/, '').split('\n'), ...a.slice(fix.end)].join('\n');
  const tmpScan = (txt) => scanText(file, txt);
  const before = tmpScan(oldText), after = tmpScan(next);
  const bad = (x) => x.tier === 'secret-exposure' || x.tier === 'legacy';
  const sameKind = (x) => x.kind === f.kind && x.algorithm === f.algorithm && Math.abs(x.line - f.line) <= Math.abs(fix.end - fix.start) + 2;
  const gone = !after.some((x) => sameKind(x) && x.tier === f.tier);
  const newBad = after.filter(bad).length > before.filter(bad).length - (bad(f) ? 1 : 0);
  return { ok: gone && !newBad, gone, newBad, text: next };
}

function scanText(file, text) {
  // Reuse the real detectors on an in-memory copy of the file.
  const d = mkdtempSync(join(tmpdir(), 'ci-fix-'));
  try { const p = join(d, file); mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, text); return scanFile(p, file); }
  finally { rmSync(d, { recursive: true, force: true }); }
}

export async function suggestFixes(root, findings, { limit = 20, useModel = true, ...opts } = {}) {
  const patches = [];
  const cands = findings.filter((f) => f.line && (f.context === 'code' || !f.context) && (f.triage ? f.triage.verdict === 'confirmed' : TRIAGE_TIERS.has(f.tier) || /CurvePreferences/.test(f.note))).slice(0, limit);
  for (const f of cands) {
    let text; try { text = readFileSync(join(root, f.file), 'utf8'); } catch { continue; }
    let fix = deterministicFix(text, f), by = 'rule';
    if (!fix && useModel && f.kind !== 'private-key-exposure' && f.tier !== 'secret-exposure') {
      try {
        const ctx = contextFor(root, f, 20);
        const ans = parseJson(await callModel([{ role: 'user', content: `${describe(f)}\n\nCode (line ${f.line} marked with >):\n${ctx}\n\n${FIX_PROMPT}` }], { ...opts, system: SYSTEM }));
        fix = { start: +ans.start, end: +ans.end, replacement: String(ans.replacement ?? ''), explanation: ans.explanation, breaking: ans.breaking }; by = 'model';
        if (!(fix.start >= 1 && fix.end >= fix.start && fix.end <= text.split('\n').length) || /<redacted/.test(fix.replacement)) fix = null;
      } catch { fix = null; }
    }
    if (!fix) continue;
    const v = validateFix(f.file, text, fix, f);
    if (!v.ok) continue;
    patches.push({ file: f.file, line: f.line, finding: `${f.kind}/${f.algorithm}`, by, explanation: fix.explanation, breaking: fix.breaking || '', diff: unifiedDiff(f.file, text, fix.start, fix.end, fix.replacement) });
  }
  return patches;
}
