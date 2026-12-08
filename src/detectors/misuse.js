// crypto-inventory: ignore-file
// Crypto API misuse: not "which algorithm" but "used wrong". Each rule is narrow on purpose
// (precision over recall) and cites where the rule comes from. Comment-only lines are skipped.
import { extname } from 'node:path';

const LANG = { '.js': 'js', '.mjs': 'js', '.cjs': 'js', '.ts': 'js', '.tsx': 'js', '.jsx': 'js', '.mts': 'js', '.cts': 'js', '.py': 'py', '.go': 'go', '.java': 'java', '.kt': 'java' };
const COMMENT = { js: /^\s*(\/\/|\/?\*)/, py: /^\s*#/, go: /^\s*(\/\/|\/?\*)/, java: /^\s*(\/\/|\/?\*)/ };
const OWASP_CRYPTO = 'https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html';
const OWASP_PW = 'https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html';
const OWASP_JWT = 'https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html';

/** Window of up to n lines starting at i, joined: lets a rule see a call that spans lines. */
const windowAt = (lines, i, n = 6) => lines.slice(i, i + n).join(' ');
/** The argument list of the first call to `fn` found in s (balanced parentheses), or null. */
function callArgs(s, fnRe) {
  const m = s.match(fnRe); if (!m) return null;
  let i = m.index + m[0].length, depth = 1; const start = i;
  for (; i < s.length && depth; i++) { if (s[i] === '(') depth++; else if (s[i] === ')') depth--; }
  return depth ? null : s.slice(start, i - 1);
}
const topLevelArgs = (args) => { const out = []; let d = 0, cur = ''; for (const c of args) { if ('([{'.includes(c)) d++; if (')]}'.includes(c)) d--; if (c === ',' && !d) { out.push(cur.trim()); cur = ''; } else cur += c; } if (cur.trim()) out.push(cur.trim()); return out; };
const isLiteral = (a) => /^(['"`])[^'"`]*\1$/.test(a) || /^b(['"])/.test(a);

export const RULES = [
  { id: 'tls-verify-disabled', langs: ['js'], re: /\brejectUnauthorized\s*:\s*false\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0/, tier: 'legacy', cwe: 'CWE-295',
    note: 'TLS certificate verification disabled: any certificate is accepted (man-in-the-middle)', source: 'https://cwe.mitre.org/data/definitions/295.html' },
  { id: 'tls-verify-disabled', langs: ['py'], re: /\bverify\s*=\s*False\b|ssl\._create_unverified_context\(|check_hostname\s*=\s*False|CERT_NONE\b/, tier: 'legacy', cwe: 'CWE-295',
    note: 'TLS certificate verification disabled', source: 'https://cwe.mitre.org/data/definitions/295.html' },
  { id: 'tls-verify-disabled', langs: ['go'], re: /\bInsecureSkipVerify\s*:\s*true\b/, tier: 'legacy', cwe: 'CWE-295',
    note: 'InsecureSkipVerify: true accepts any certificate', source: 'https://pkg.go.dev/crypto/tls#Config' },
  { id: 'ecb-mode', langs: ['js'], re: /createCipher(?:iv)?\(\s*['"`][a-z0-9-]*-ecb['"`]/i, tier: 'legacy', cwe: 'CWE-327', note: 'ECB mode leaks plaintext patterns; use AES-GCM', source: OWASP_CRYPTO },
  { id: 'ecb-mode', langs: ['py'], re: /\bmodes\.ECB\(|\bAES\.MODE_ECB\b|\bDES3?\.MODE_ECB\b/, tier: 'legacy', cwe: 'CWE-327', note: 'ECB mode leaks plaintext patterns; use AES-GCM', source: OWASP_CRYPTO },
  { id: 'ecb-mode', langs: ['java'], re: /Cipher\.getInstance\(\s*"(?:AES|DES|DESede)(?:\/ECB\/[^"]*)?"/, tier: 'legacy', cwe: 'CWE-327', note: 'ECB (explicit, or the JCA default for "AES")', source: OWASP_CRYPTO },
  { start: /createCipheriv\(/, id: 'static-iv', langs: ['js'], check: (w) => { const a = callArgs(w, /createCipheriv\(/); if (!a) return false; const p = topLevelArgs(a); return p.length >= 3 && (/^Buffer\.alloc\(\s*\d+\s*\)$/.test(p[2]) || /^Buffer\.from\(\s*['"`]/.test(p[2]) || isLiteral(p[2])); },
    tier: 'legacy', cwe: 'CWE-329', note: 'constant IV/nonce passed to createCipheriv: with GCM this breaks confidentiality and integrity; generate it with randomBytes', source: OWASP_CRYPTO },
  { id: 'static-iv', langs: ['py'], re: /\b(?:iv|nonce)\s*=\s*b['"]|AES\.new\([^)]*,\s*(?:iv|nonce)\s*=\s*b['"]|modes\.(?:CBC|GCM|CTR)\(\s*b['"]/, tier: 'legacy', cwe: 'CWE-329', note: 'constant IV/nonce; generate it with os.urandom', source: OWASP_CRYPTO },
  { start: /pbkdf2(?:Sync)?\(/, id: 'weak-pbkdf2', langs: ['js'], check: (w) => { const a = callArgs(w, /pbkdf2(?:Sync)?\(/); if (!a) return false; const n = Number(topLevelArgs(a)[2]); return n > 0 && n < 100000; },
    tier: 'legacy', cwe: 'CWE-916', note: 'PBKDF2 with fewer than 100,000 iterations (OWASP: 600,000 for PBKDF2-HMAC-SHA256)', source: OWASP_PW },
  { start: /pbkdf2_hmac\(/, id: 'weak-pbkdf2', langs: ['py'], check: (w) => { const a = callArgs(w, /pbkdf2_hmac\(/); if (!a) return false; const n = Number(topLevelArgs(a)[3]); return n > 0 && n < 100000; },
    tier: 'legacy', cwe: 'CWE-916', note: 'PBKDF2 with fewer than 100,000 iterations (OWASP: 600,000 for SHA-256)', source: OWASP_PW },
  { start: /pbkdf2\.Key\(/, id: 'weak-pbkdf2', langs: ['go'], check: (w) => { const a = callArgs(w, /pbkdf2\.Key\(/); if (!a) return false; const n = Number(topLevelArgs(a)[2]); return n > 0 && n < 100000; },
    tier: 'legacy', cwe: 'CWE-916', note: 'PBKDF2 with fewer than 100,000 iterations', source: OWASP_PW },
  { id: 'fast-hash-password', langs: ['js', 'py', 'go', 'java'], re: /(?:createHash\(\s*['"`](?:md5|sha1|sha256)['"`]\)|hashlib\.(?:md5|sha1|sha256)\(|md5\.Sum\(|sha1\.Sum\(|sha256\.Sum256\(|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1|SHA-256)")[^\n]*\b(?:password|passwd|pwd)\b|\b(?:password|passwd|pwd)\b[^\n]*(?:createHash\(\s*['"`](?:md5|sha1|sha256)|hashlib\.(?:md5|sha1|sha256)\(|md5\.Sum\(|sha1\.Sum\()/i,
    tier: 'legacy', cwe: 'CWE-916', note: 'password hashed with a fast hash; use Argon2id, scrypt or bcrypt', source: OWASP_PW },
  { id: 'insecure-random', langs: ['js'], re: /Math\.random\(\)[^\n]*\b(?:token|secret|key|password|nonce|salt|otp|session)\b|\b(?:token|secret|key|password|nonce|salt|otp|session)\w*\s*[:=][^\n]*Math\.random\(\)/i,
    tier: 'legacy', cwe: 'CWE-338', note: 'Math.random() is not cryptographically secure; use crypto.randomBytes / randomUUID', source: 'https://cwe.mitre.org/data/definitions/338.html' },
  { id: 'insecure-random', langs: ['py'], re: /\brandom\.(?:random|randint|choice|choices|getrandbits)\([^\n]*\b(?:token|secret|key|password|nonce|salt|otp)\b|\b(?:token|secret|key|password|nonce|salt|otp)\w*\s*=\s*[^\n]*\brandom\.(?:random|randint|choice|choices|getrandbits)\(/i,
    tier: 'legacy', cwe: 'CWE-338', note: 'random module is not cryptographically secure; use secrets', source: 'https://docs.python.org/3/library/random.html' },
  { start: /\bjwt\.verify\(/, id: 'jwt-verify-no-algorithms', langs: ['js'], check: (w) => { const a = callArgs(w, /\bjwt\.verify\(/); if (a == null) return false; const p = topLevelArgs(a); return p.length >= 2 && !/algorithms\s*:/.test(a); },
    tier: 'legacy', cwe: 'CWE-347', note: 'jwt.verify without an algorithms allow-list: pin the expected algorithm (alg confusion, "none")', source: OWASP_JWT },
  { id: 'jwt-signature-not-verified', langs: ['py'], re: /["']verify_signature["']\s*:\s*False|\bverify\s*=\s*False[^\n]*jwt|jwt\.decode\([^)]*verify\s*=\s*False/, tier: 'legacy', cwe: 'CWE-347', note: 'JWT decoded without signature verification', source: OWASP_JWT },
  { id: 'jwt-signature-not-verified', langs: ['go'], re: /\bParseUnverified\(/, tier: 'legacy', cwe: 'CWE-347', note: 'JWT parsed without verifying the signature (fine only for reading the header before verification)', source: OWASP_JWT },
  { start: /\bjwt\.(?:sign|verify)\(/, id: 'jwt-hardcoded-secret', langs: ['js'], check: (w) => { const a = callArgs(w, /\bjwt\.(?:sign|verify)\(/); if (a == null) return false; const p = topLevelArgs(a); return p.length >= 2 && isLiteral(p[1]); },
    tier: 'secret-exposure', cwe: 'CWE-798', note: 'JWT signed/verified with a hard-coded secret (value not shown); load it from a secret store', source: 'https://cwe.mitre.org/data/definitions/798.html' },
  { start: /\bjwt\.(?:encode|decode)\(/, id: 'jwt-hardcoded-secret', langs: ['py'], check: (w) => { const a = callArgs(w, /\bjwt\.(?:encode|decode)\(/); if (a == null) return false; const p = topLevelArgs(a); return p.length >= 2 && isLiteral(p[1].replace(/^key\s*=\s*/, '')); },
    tier: 'secret-exposure', cwe: 'CWE-798', note: 'JWT signed/verified with a hard-coded secret (value not shown)', source: 'https://cwe.mitre.org/data/definitions/798.html' },
];

export function detectMisuse(file, text) {
  const lang = LANG[extname(file).toLowerCase()];
  if (!lang) return [];
  const lines = text.split('\n');
  const out = [];
  const seen = new Set();
  lines.forEach((l, i) => {
    if (l.length > 2000 || COMMENT[lang].test(l)) return;
    for (const r of RULES) {
      if (!r.langs.includes(lang)) continue;
      const hit = r.re ? r.re.test(l) : r.start.test(l) && r.check(windowAt(lines, i));
      if (!hit) continue;
      const key = `${r.id}:${i}`; if (seen.has(key)) continue; seen.add(key);
      out.push({ file, line: i + 1, kind: 'misuse', algorithm: r.id, detail: r.cwe, tier: r.tier, note: r.note, source: r.source });
    }
  });
  return out;
}
