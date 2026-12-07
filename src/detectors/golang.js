// crypto-inventory: ignore-file
// Go TLS: what crypto/tls does by default (from go.mod) and explicit tls.Config.CurvePreferences.
//
// Go 1.24+ crypto/tls offers X25519MLKEM768 by default when CurvePreferences is unset.
// Go 1.23 offered the draft X25519Kyber768Draft00 by default. GODEBUG tlsmlkem=0 (1.24+) or
// tlskyber=0 (1.23) turns the hybrid off. Setting CurvePreferences without a hybrid ID also
// turns it off for that config.
// GODEBUG defaults follow the `go` line of the main module's go.mod (or `godebug default=goX`),
// not the toolchain that builds it (https://go.dev/doc/godebug), so the `toolchain` line is ignored.
import { basename } from 'node:path';
import { curvesFinding } from './tls.js';

const GO_DIRECTIVE = /^go\s+(\d+)\.(\d+)/;
const GODEBUG_DEFAULT = /\bdefault\s*=\s*go(\d+)\.(\d+)/;
const PQ_OFF = /\b(tlsmlkem|tlskyber)\s*=\s*0\b/;
const INSIDE_GODEBUG = /^godebug\b/;

/** One finding per go.mod: the crypto/tls default implied by the Go version. */
export function detectGoMod(file, text) {
  if (basename(file) !== 'go.mod') return [];
  const lines = text.split('\n');
  let ver = null, line = 0, off = null, dflt = null, inGodebug = false;
  lines.forEach((l, i) => {
    const t = l.replace(/\/\/.*$/, '').trim();
    const opens = INSIDE_GODEBUG.test(t);
    if (opens) inGodebug = t.includes('(') && !t.includes(')');
    const g = t.match(GO_DIRECTIVE);
    if (g) { ver = [+g[1], +g[2]]; line = i + 1; }
    if (opens || inGodebug) {
      const d = t.match(GODEBUG_DEFAULT);
      if (d) dflt = { v: [+d[1], +d[2]], line: i + 1 };
      const o = t.match(PQ_OFF);
      if (o) off = { line: i + 1, flag: o[1] };
    }
    if (inGodebug && t === ')') inGodebug = false;
  });
  if (dflt) { ver = dflt.v; line = dflt.line; }
  if (!ver) return [];
  const v = `${ver[0]}.${ver[1]}`;
  const base = { file, line, kind: 'tls-default', algorithm: 'ecdh-groups' };
  if (off) return [{ ...base, line: off.line, detail: `Go ${v}, ${off.flag}=0`, tier: 'watch-ecc', note: `godebug ${off.flag}=0 turns off the hybrid PQ default in crypto/tls` }];
  if (ver[0] > 1 || ver[1] >= 24) return [{ ...base, detail: `Go ${v} default: X25519MLKEM768, X25519, P-256...`, tier: 'pq-hybrid', note: 'crypto/tls offers X25519MLKEM768 by default when tls.Config.CurvePreferences is unset (GODEBUG defaults follow the go line of the main module)' }];
  if (ver[1] === 23) return [{ ...base, detail: `Go ${v} default: X25519Kyber768Draft00, X25519...`, tier: 'pq-hybrid', note: 'draft Kyber hybrid by default; it is deprecated, upgrade to Go 1.24+ for standard X25519MLKEM768' }];
  return [{ ...base, detail: `Go ${v} default: X25519, P-256...`, tier: 'watch-ecc', note: 'no hybrid PQ default before Go 1.23; Go 1.24+ enables X25519MLKEM768 by default' }];
}

const CURVE_PREFS = /\bCurvePreferences\s*(?::|=)\s*(.*)$/;
const GO_CURVE_ID = /\b(?:tls\.)?(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519|CurveP256|CurveP384|CurveP521)\b/g;

/** tls.Config{CurvePreferences: []tls.CurveID{...}} and cfg.CurvePreferences = ... in .go files. */
export function detectGoTls(file, text) {
  if (!/\.go$/.test(file) || !text.includes('CurvePreferences')) return [];
  const out = [];
  const lines = text.split('\n');
  lines.forEach((l, i) => {
    if (/^\s*\/\//.test(l)) return;
    const m = l.match(CURVE_PREFS);
    if (!m) return;
    let src = m[1];
    // Literal list may span lines until the closing brace.
    if (/\[\]\s*(?:tls\.)?CurveID\s*\{/.test(src) && !/\}/.test(src.slice(src.indexOf('{')))) {
      for (let j = i + 1; j < Math.min(lines.length, i + 20); j++) { src += ' ' + lines[j]; if (/\}/.test(lines[j])) break; }
    }
    const ids = [...src.matchAll(GO_CURVE_ID)].map((x) => x[1]);
    if (ids.length && /\[\]\s*(?:tls\.)?CurveID\s*\{/.test(src)) {
      const f = curvesFinding(file, i + 1, ids.join(','), 'go tls.Config CurvePreferences');
      if (f.tier !== 'pq-hybrid') f.note += '; an explicit list without a hybrid ID turns off the Go 1.24+ default';
      out.push(f);
    } else if (!/^\s*nil\b/.test(src)) {
      out.push({ file, line: i + 1, kind: 'tls-config', algorithm: 'ecdh-groups', detail: 'set from variable', tier: 'info', note: 'go tls.Config CurvePreferences set from a variable or function; check it includes X25519MLKEM768' });
    }
  });
  return out;
}
