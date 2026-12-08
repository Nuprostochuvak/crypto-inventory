// crypto-inventory: ignore-file
// Walks a directory tree (no symlinks escaping the root) and runs every detector on each file.
import { readdirSync, lstatSync, statSync, readFileSync, realpathSync } from 'node:fs';
import { join, relative, sep, basename } from 'node:path';
import { detectKeys } from './detectors/keys.js';
import { detectTls, detectYamlTls, detectTomlTls } from './detectors/tls.js';
import { detectSshConfig } from './detectors/sshconfig.js';
import { detectJwt } from './detectors/jwt.js';
import { detectCode } from './detectors/code.js';
import { detectGoMod, detectGoTls } from './detectors/golang.js';
import { detectMisuse } from './detectors/misuse.js';
import { detectDeps } from './detectors/deps.js';
import { TIERS, severity } from './tiers.js';
import { globToRegExp } from './util.js';
import { pathContext, compileGlobs, CONTEXTS } from './context.js';

export const DEFAULT_IGNORES = ['node_modules', '.git', 'dist'];
export const DEFAULT_MAX_SIZE = 2 * 1024 * 1024;
const IGNORE_MARK = 'crypto-inventory: ignore-file';

/** Yield absolute file paths under root. Symlinks are followed only if they resolve inside root. */
export function* walk(root, { ignore = [], maxSize = DEFAULT_MAX_SIZE, skipped = [] } = {}) {
  const realRoot = realpathSync(root);
  const patterns = ignore.map(globToRegExp);
  const ignored = (rel) => {
    const name = basename(rel);
    return DEFAULT_IGNORES.includes(name) || patterns.some((p) => p.test(rel) || p.test(name));
  };
  const visited = new Set();
  const stack = [realRoot];
  if (!lstatSync(realRoot).isDirectory()) { yield realRoot; return; }
  while (stack.length) {
    const dir = stack.pop();
    if (visited.has(dir)) continue;
    visited.add(dir);
    let entries;
    try { entries = readdirSync(dir).sort(); } catch { continue; }
    for (const name of entries) {
      let p = join(dir, name);
      const rel = relative(realRoot, p).split(sep).join('/');
      if (ignored(rel)) continue;
      let st;
      try {
        st = lstatSync(p);
        if (st.isSymbolicLink()) {
          const target = realpathSync(p);
          if (target !== realRoot && !target.startsWith(realRoot + sep)) { skipped.push({ file: rel, reason: 'symlink outside root' }); continue; }
          p = target;
          st = statSync(p);
        }
      } catch { continue; }
      if (st.isDirectory()) stack.push(p);
      else if (st.isFile()) {
        if (st.size > maxSize) skipped.push({ file: rel, reason: `larger than ${maxSize} bytes` });
        else yield p;
      }
    }
  }
}

/** Heuristic: binary if a NUL byte appears in the first 8 KB. */
const isTextBuffer = (buf) => !buf.subarray(0, 8192).includes(0);

// Inline suppression, on the finding's line or the line above, in any comment syntax:
//   crypto-inventory: ignore[legacy,jwt-verify-no-algorithms] reason why this is acceptable
// Names match a finding's tier, kind or algorithm; bare `ignore` matches everything on the line.
const SUPPRESS = /crypto-inventory:\s*ignore(?!-file)(?:\[([^\]]*)\])?[:\s]*(.*)$/;
export function applySuppressions(findings, text) {
  if (!text.includes('crypto-inventory: ignore')) return;
  const lines = text.split('\n');
  const at = (n) => { const m = (lines[n - 1] || '').match(SUPPRESS); return m ? { names: m[1] ? m[1].split(',').map((x) => x.trim().toLowerCase()).filter(Boolean) : null, reason: m[2].replace(/\s*(\*\/|-->|#)\s*$/, '').trim() } : null; };
  for (const f of findings) {
    if (!f.line) continue;
    const s = at(f.line) || at(f.line - 1);
    if (!s) continue;
    if (s.names && !s.names.some((n) => [f.tier, f.kind, String(f.algorithm).toLowerCase()].includes(n))) continue;
    f.suppressed = s.reason || '(no reason given)';
  }
}

/** Run all detectors on one file. `display` is the path shown in findings.
 *  Each detector runs on its own: one that throws is recorded in `errors` and the rest still run. */
export function scanFile(abs, display, errors = []) {
  const buf = readFileSync(abs);
  const text = isTextBuffer(buf);
  const run = (name, fn) => {
    try { return fn(); } catch (e) { errors.push({ file: display, detector: name, reason: String(e && e.message || e).slice(0, 200) }); return []; }
  };
  const out = run('keys', () => detectKeys(display, buf, text));
  if (!text) return out;
  const s = buf.toString('utf8');
  if (s.slice(0, 300).includes(IGNORE_MARK)) return out;
  const detectors = { tls: detectTls, yaml: detectYamlTls, toml: detectTomlTls, ssh: detectSshConfig, jwt: detectJwt, code: detectCode, gomod: detectGoMod, gotls: detectGoTls, misuse: detectMisuse, deps: detectDeps };
  for (const [name, fn] of Object.entries(detectors)) out.push(...run(name, () => fn(display, s)));
  applySuppressions(out, s);
  return out;
}

/** Scan a path. Returns { root, files, skipped, findings, summary }. */
export function scan(root, opts = {}) {
  const skipped = [];
  const errors = [];
  const realRoot = realpathSync(root);
  const isDir = lstatSync(realRoot).isDirectory();
  let findings = [];
  let files = 0;
  for (const abs of walk(root, { ...opts, skipped })) {
    files++;
    const display = isDir ? relative(realRoot, abs).split(sep).join('/') : basename(abs);
    try { findings.push(...scanFile(abs, display, errors)); } catch (e) { skipped.push({ file: display, reason: e.code || e.message }); }
  }
  // De-duplicate (same place, same algorithm, same kind) and sort by severity then path.
  const seen = new Set();
  findings = findings.filter((f) => {
    const k = `${f.file}:${f.line}:${f.kind}:${f.algorithm}:${f.detail}`;
    return seen.has(k) ? false : seen.add(k);
  });
  const suppressed = findings.filter((f) => f.suppressed);
  findings = findings.filter((f) => !f.suppressed);
  const testRes = compileGlobs(opts.testPaths);
  for (const f of findings) f.context = pathContext(f.file, testRes);
  if (opts.prodOnly) findings = findings.filter((f) => f.context === 'code');
  findings.sort((a, b) => severity(a.tier) - severity(b.tier) || a.file.localeCompare(b.file) || a.line - b.line);
  const summary = summarize(findings);
  const byContext = Object.fromEntries(CONTEXTS.map((c) => [c, findings.filter((f) => f.context === c).length]));
  return { root, files, skipped, errors, findings, summary, byContext, suppressed };
}

export const summarize = (findings) => Object.fromEntries(TIERS.map((t) => [t, findings.filter((f) => f.tier === t).length]));

/** CI exit code: 2 if any secret exposure or legacy crypto, else 0. */
export const exitCodeFor = (summary) => (summary['secret-exposure'] || summary.legacy ? 2 : 0);
