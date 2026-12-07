// crypto-inventory: ignore-file
// Walks a directory tree (no symlinks escaping the root) and runs every detector on each file.
import { readdirSync, lstatSync, statSync, readFileSync, realpathSync } from 'node:fs';
import { join, relative, sep, basename } from 'node:path';
import { detectKeys } from './detectors/keys.js';
import { detectTls, detectYamlTls } from './detectors/tls.js';
import { detectSshConfig } from './detectors/sshconfig.js';
import { detectJwt } from './detectors/jwt.js';
import { detectCode } from './detectors/code.js';
import { TIERS, severity } from './tiers.js';
import { globToRegExp } from './util.js';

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

/** Run all detectors on one file. `display` is the path shown in findings. */
export function scanFile(abs, display) {
  const buf = readFileSync(abs);
  const text = isTextBuffer(buf);
  const out = detectKeys(display, buf, text);
  if (!text) return out;
  const s = buf.toString('utf8');
  if (s.slice(0, 300).includes(IGNORE_MARK)) return out;
  return out.concat(detectTls(display, s), detectYamlTls(display, s), detectSshConfig(display, s), detectJwt(display, s), detectCode(display, s));
}

/** Scan a path. Returns { root, files, skipped, findings, summary }. */
export function scan(root, opts = {}) {
  const skipped = [];
  const realRoot = realpathSync(root);
  const isDir = lstatSync(realRoot).isDirectory();
  let findings = [];
  let files = 0;
  for (const abs of walk(root, { ...opts, skipped })) {
    files++;
    const display = isDir ? relative(realRoot, abs).split(sep).join('/') : basename(abs);
    try { findings.push(...scanFile(abs, display)); } catch (e) { skipped.push({ file: display, reason: e.code || e.message }); }
  }
  // De-duplicate (same place, same algorithm, same kind) and sort by severity then path.
  const seen = new Set();
  findings = findings.filter((f) => {
    const k = `${f.file}:${f.line}:${f.kind}:${f.algorithm}:${f.detail}`;
    return seen.has(k) ? false : seen.add(k);
  });
  findings.sort((a, b) => severity(a.tier) - severity(b.tier) || a.file.localeCompare(b.file) || a.line - b.line);
  const summary = Object.fromEntries(TIERS.map((t) => [t, findings.filter((f) => f.tier === t).length]));
  return { root, files, skipped, findings, summary };
}

/** CI exit code: 2 if any secret exposure or legacy crypto, else 0. */
export const exitCodeFor = (summary) => (summary['secret-exposure'] || summary.legacy ? 2 : 0);
