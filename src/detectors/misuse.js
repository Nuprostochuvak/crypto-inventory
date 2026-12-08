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
const isLiteral = (a) => (/^(['"`])[^'"`]*\1$/.test(a) && !a.includes('${')) || /^b(['"])/.test(a);

export const RULES = [
  { id: 'tls-verify-disabled', langs: ['js'], re: /\brejectUnauthorized\s*:\s*false\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0/, tier: 'legacy', cwe: 'CWE-295',
    note: 'TLS certificate verification disabled: any certificate is accepted (man-in-the-middle)', source: 'https://cwe.mitre.org/data/definitions/295.html' },
  { id: 'tls-verify-disabled', langs: ['py'], re: /\bverify\s*=\s*False\b|ssl\._create_unverified_context\(|check_hostname\s*=\s*False|CERT_NONE\b/, tier: 'legacy', cwe: 'CWE-295',
    note: 'TLS certificate verification disabled', source: 'https://cwe.mitre.org/data/definitions/295.html' },
  { id: 'tls-verify-disabled', langs: ['go'], re: /\bInsecureSkipVerify\s*:\s*true\b/, notNear: /websocket|AcceptOptions/, tier: 'legacy', cwe: 'CWE-295',
    note: 'InsecureSkipVerify: true accepts any certificate', source: 'https://pkg.go.dev/crypto/tls#Config' },
  { id: 'ecb-mode', langs: ['js'], re: /createCipher(?:iv)?\(\s*['"`][a-z0-9-]*-ecb['"`]/i, tier: 'legacy', cwe: 'CWE-327', note: 'ECB mode leaks plaintext patterns; use AES-GCM', source: OWASP_CRYPTO },
  { id: 'ecb-mode', langs: ['py'], re: /\bmodes\.ECB\(|\bAES\.MODE_ECB\b|\bDES3?\.MODE_ECB\b/, tier: 'legacy', cwe: 'CWE-327', note: 'ECB mode leaks plaintext patterns; use AES-GCM', source: OWASP_CRYPTO },
  { id: 'ecb-mode', langs: ['java'], re: /Cipher\.getInstance\(\s*"(?:AES|DES|DESede)(?:\/ECB\/[^"]*)?"/, tier: 'legacy', cwe: 'CWE-327', note: 'ECB (explicit, or the JCA default for "AES")', source: OWASP_CRYPTO },
  { start: /createCipheriv\(/, id: 'static-iv', langs: ['js'], check: (w) => { const a = callArgs(w, /createCipheriv\(/); if (!a) return false; const p = topLevelArgs(a); return p.length >= 3 && !/ecb/i.test(p[0]) && (/^Buffer\.alloc\(\s*\d+\s*\)$/.test(p[2]) || /^Buffer\.from\(\s*['"`]/.test(p[2]) || isLiteral(p[2])); },
    tier: 'legacy', cwe: 'CWE-329', note: 'constant IV/nonce passed to createCipheriv: with GCM this breaks confidentiality and integrity; generate it with randomBytes', source: OWASP_CRYPTO },
  { id: 'static-iv', langs: ['py'], re: /\b(?:iv|nonce)\s*=\s*b['"]|AES\.new\([^)]*,\s*(?:iv|nonce)\s*=\s*b['"]|modes\.(?:CBC|GCM|CTR)\(\s*b['"]/, tier: 'legacy', cwe: 'CWE-329', note: 'constant IV/nonce; generate it with os.urandom', source: OWASP_CRYPTO },
  { adjust: (w) => (/pass|pwd/i.test(w) ? null : ['info', 'PBKDF2 with fewer than 100,000 iterations on a non-password input: fine for high-entropy secrets, weak for passwords']), start: /pbkdf2(?:Sync)?\(/, id: 'weak-pbkdf2', langs: ['js'], check: (w) => { const a = callArgs(w, /pbkdf2(?:Sync)?\(/); if (!a) return false; const n = Number(topLevelArgs(a)[2]); return n > 0 && n < 100000; },
    tier: 'legacy', cwe: 'CWE-916', note: 'PBKDF2 with fewer than 100,000 iterations (OWASP: 600,000 for PBKDF2-HMAC-SHA256)', source: OWASP_PW },
  { adjust: (w) => (/pass|pwd/i.test(w) ? null : ['info', 'PBKDF2 with fewer than 100,000 iterations on a non-password input: fine for high-entropy secrets, weak for passwords']), start: /pbkdf2_hmac\(/, id: 'weak-pbkdf2', langs: ['py'], check: (w) => { const a = callArgs(w, /pbkdf2_hmac\(/); if (!a) return false; const n = Number(topLevelArgs(a)[3]); return n > 0 && n < 100000; },
    tier: 'legacy', cwe: 'CWE-916', note: 'PBKDF2 with fewer than 100,000 iterations (OWASP: 600,000 for SHA-256)', source: OWASP_PW },
  { adjust: (w) => (/pass|pwd/i.test(w) ? null : ['info', 'PBKDF2 with fewer than 100,000 iterations on a non-password input: fine for high-entropy secrets, weak for passwords']), start: /pbkdf2\.Key\(/, id: 'weak-pbkdf2', langs: ['go'], check: (w) => { const a = callArgs(w, /pbkdf2\.Key\(/); if (!a) return false; const n = Number(topLevelArgs(a)[2]); return n > 0 && n < 100000; },
    tier: 'legacy', cwe: 'CWE-916', note: 'PBKDF2 with fewer than 100,000 iterations', source: OWASP_PW },
  { id: 'fast-hash-password', langs: ['js', 'py', 'go', 'java'], re: /(?:createHash\(\s*['"`](?:md5|sha1|sha256)['"`]\)|hashlib\.(?:md5|sha1|sha256)\(|md5\.Sum\(|sha1\.Sum\(|sha256\.Sum256\(|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1|SHA-256)")[^\n]*\b(?:password|passwd|pwd)\b|\b(?:password|passwd|pwd)\b[^\n]*(?:createHash\(\s*['"`](?:md5|sha1|sha256)|hashlib\.(?:md5|sha1|sha256)\(|md5\.Sum\(|sha1\.Sum\()/i,
    tier: 'legacy', cwe: 'CWE-916', note: 'password hashed with a fast hash; use Argon2id, scrypt or bcrypt', source: OWASP_PW },
  { id: 'insecure-random', langs: ['js'], re: /Math\.random\(\)[^\n]*\b(?:token|secret|password|nonce|salt|otp|session|api_?key|secret_?key|private_?key)\b|\b(?:token|secret|password|nonce|salt|otp|session|apiKey|secretKey|privateKey)\w*\s*[:=][^\n]*Math\.random\(\)/i,
    tier: 'legacy', cwe: 'CWE-338', note: 'Math.random() is not cryptographically secure; use crypto.randomBytes / randomUUID', source: 'https://cwe.mitre.org/data/definitions/338.html' },
  { id: 'insecure-random', langs: ['py'], re: /\brandom\.(?:random|randint|choice|choices|getrandbits)\([^\n]*\b(?:token|secret|password|nonce|salt|otp|api_key|secret_key)\b|\b(?:token|secret|password|nonce|salt|otp|api_key|secret_key)\w*\s*=\s*[^\n]*\brandom\.(?:random|randint|choice|choices|getrandbits)\(/i,
    tier: 'legacy', cwe: 'CWE-338', note: 'random module is not cryptographically secure; use secrets', source: 'https://docs.python.org/3/library/random.html' },
  { adjust: (w) => (/,\s*[\w.$`{}]*secret/i.test(w) ? ['info', 'jwt.verify without an algorithms allow-list, with an HMAC secret: jsonwebtoken 9+ already limits a string secret to HS*, so this is hardening, not a hole; pin it anyway'] : null), start: /\bjwt\.verify\(/, id: 'jwt-verify-no-algorithms', langs: ['js'], check: (w) => { const a = callArgs(w, /\bjwt\.verify\(/); if (a == null) return false; const p = topLevelArgs(a); return p.length >= 2 && !/algorithms\s*:/.test(a); },
    tier: 'legacy', cwe: 'CWE-347', note: 'jwt.verify without an algorithms allow-list: pin the expected algorithm (alg confusion, "none")', source: OWASP_JWT },
  { tierDefault: 'info', id: 'jwt-signature-not-verified', langs: ['py'], re: /["']verify_signature["']\s*:\s*False|\bverify\s*=\s*False[^\n]*jwt|jwt\.decode\([^)]*verify\s*=\s*False/, tier: 'legacy', cwe: 'CWE-347', note: 'JWT decoded without signature verification: fine for reading the header (kid) before verifying; a problem only if the result is trusted', source: OWASP_JWT },
  { tierDefault: 'info', id: 'jwt-signature-not-verified', langs: ['go'], re: /\bParseUnverified\(/, tier: 'legacy', cwe: 'CWE-347', note: 'JWT parsed without verifying the signature: fine for reading the header (kid) before verifying; a problem only if the result is trusted', source: OWASP_JWT },
  { start: /\bjwt\.(?:sign|verify)\(/, id: 'jwt-hardcoded-secret', langs: ['js'], check: (w) => { const a = callArgs(w, /\bjwt\.(?:sign|verify)\(/); if (a == null) return false; const p = topLevelArgs(a); return p.length >= 2 && isLiteral(p[1]); },
    tier: 'secret-exposure', cwe: 'CWE-798', note: 'JWT signed/verified with a hard-coded secret (value not shown); load it from a secret store', source: 'https://cwe.mitre.org/data/definitions/798.html' },
  { start: /\bjwt\.(?:encode|decode)\(/, id: 'jwt-hardcoded-secret', langs: ['py'], check: (w) => { const a = callArgs(w, /\bjwt\.(?:encode|decode)\(/); if (a == null) return false; const p = topLevelArgs(a); return p.length >= 2 && isLiteral(p[1].replace(/^key\s*=\s*/, '')); },
    tier: 'secret-exposure', cwe: 'CWE-798', note: 'JWT signed/verified with a hard-coded secret (value not shown)', source: 'https://cwe.mitre.org/data/definitions/798.html' },
];

// Another tool's inline suppression on the line means someone already reviewed it.
const OTHER_SUPPRESS = /\bnosec\b|#\s*noqa\b|\blgtm\s*\[|nosemgrep|NOLINT|NOSONAR|codeql\[|eslint-disable[^\n]*security/i;
// A flag or branch right above means verification is off only when someone configures it.
const OPT_IN = /\b(if|else|case|elif|switch)\b[^\n]*(insecure|skip|unsafe|ignore|allow|accept|validate|verify|ssl_?mode|sslmode|tls_?mode|self[_-]?signed|loopback|localhost|mode\b)|(insecure|ignore\w*(ssl|tls|cert)|skip\w*verif|unsafe\w*tls|accept_invalid|allow\w*insecure|validate_certs|verify_ssl|isLoopback\w*)\w*\s*(===?|:|\?)/i;
// Go: InsecureSkipVerify plus a custom VerifyConnection/VerifyPeerCertificate is a replacement, not a hole.
const GO_CUSTOM_VERIFY = /VerifyConnection|VerifyPeerCertificate|not skipping verification/;
// JS: rejectUnauthorized only matters in a TLS/HTTPS options object.
const JS_TLS_CONTEXT = /https?\.Agent|tls\.|tlsOptions|\bssl\b|httpsAgent|Agent\(|axios|\bca\s*:|\bcert\s*:|connect\(|Pool\(|new Client\(|createConnection|NODE_TLS_REJECT_UNAUTHORIZED/i;
const PROTOCOL = /ntlm|yubikey|htpasswd|legacy|compat|migration/i;

export function detectMisuse(file, text) {
  const lang = LANG[extname(file).toLowerCase()];
  if (!lang) return [];
  const lines = text.split('\n');
  const out = [];
  const seen = new Set();
  let inDoc = false;
  lines.forEach((l, i) => {
    if (lang === 'py') { const q = (l.match(/"""|'''/g) || []).length; const was = inDoc; if (q % 2) inDoc = !inDoc; if (was || (q && inDoc) || /^\s*>>>/.test(l)) return; }
    if (l.length > 2000 || COMMENT[lang].test(l)) return;
    for (const r of RULES) {
      if (!r.langs.includes(lang)) continue;
      const hit = r.re ? r.re.test(l) : r.start.test(l) && r.check(windowAt(lines, i));
      if (!hit) continue;
      const key = `${r.id}:${i}`; if (seen.has(key)) continue; seen.add(key);
      if (r.notNear && r.notNear.test(lines.slice(Math.max(0, i - 3), i + 1).join(' '))) continue;
      if (/^\s*(import|from\s+\S+\s+import)\b/.test(l)) continue; // an import is not a use
      if (r.id === 'tls-verify-disabled') {
        if (/CERT_NONE\s*:/.test(l)) continue; // enum mapping, not a setting
        if (/requestCert\s*:\s*true/.test(lines.slice(Math.max(0, i - 4), i + 3).join(' '))) continue; // server side: optional client certs, not an unverified server
        if (out.some((x) => x.algorithm === r.id && i + 1 - x.line <= 2)) continue; // one finding per block
        if (lang === 'go' && GO_CUSTOM_VERIFY.test(lines.slice(Math.max(0, i - 6), i + 15).join(' '))) continue;
        if (lang === 'js' && !JS_TLS_CONTEXT.test(lines.slice(Math.max(0, i - 6), i + 3).join(' '))) continue;
      }
      let tier = r.tierDefault || r.tier, note = r.note;
      const adj = r.adjust && r.adjust(windowAt(lines, i));
      if (adj) [tier, note] = adj;
      if (tier === 'legacy' && OTHER_SUPPRESS.test(l)) { tier = 'info'; note = `${note} (already acknowledged by another tool's inline suppression)`; }
      else if (tier === 'legacy' && r.id === 'tls-verify-disabled' && OPT_IN.test(lines.slice(Math.max(0, i - 5), i + 1).join(' '))) { tier = 'info'; note = `${note} (opt-in: only when configured; make sure it is off in production)`; }
      else if (tier === 'legacy' && PROTOCOL.test(file + ' ' + lines.slice(Math.max(0, i - 5), i + 1).join(' '))) { tier = 'info'; note = `${note} (looks protocol- or compatibility-mandated: check it is not used for new data)`; }
      out.push({ file, line: i + 1, kind: 'misuse', algorithm: r.id, detail: r.cwe, tier, note, source: r.source });
    }
  });
  return out;
}
