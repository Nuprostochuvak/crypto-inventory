// crypto-inventory: ignore-file
// Dependency manifests: crypto libraries are evidence, not proof (a library can do anything),
// so these findings never go above `info`, except post-quantum libraries (pq-other).
import { basename } from 'node:path';

// name -> [tier, note]
const LIBS = {
  // Node
  'jsonwebtoken': ['info', 'JWT library: pin algorithms in jwt.verify'],
  'jose': ['info', 'JOSE library (supports ML-DSA in recent versions)'],
  'node-forge': ['info', 'pure-JS crypto/TLS/PKI; history of signature-verification CVEs, keep updated'],
  'crypto-js': ['info', 'crypto-js is discontinued (no longer maintained); migrate to Web Crypto / node:crypto'],
  'elliptic': ['info', 'elliptic: pure-JS ECC with past signature-malleability CVEs; prefer @noble/curves'],
  'tweetnacl': ['info', 'NaCl port: X25519/Ed25519 (watch-ecc class)'],
  '@noble/curves': ['info', 'audited pure-JS ECC'],
  '@noble/post-quantum': ['pq-other', 'ML-KEM / ML-DSA / SLH-DSA in JS'],
  'node-jose': ['info', 'JOSE library'],
  // Python
  'cryptography': ['info', 'pyca/cryptography (ML-KEM/ML-DSA in recent versions)'],
  'pycryptodome': ['info', 'PyCryptodome'],
  'pycrypto': ['info', 'PyCrypto is unmaintained since 2013 with known CVEs; migrate to cryptography'],
  'ecdsa': ['info', 'python-ecdsa: maintainers state it is not side-channel safe; prefer cryptography'],
  'pyjwt': ['info', 'PyJWT: pass algorithms= to jwt.decode'],
  'python-jose': ['info', 'python-jose: slow maintenance and past CVEs; consider joserfc or PyJWT'],
  'pyopenssl': ['info', 'pyOpenSSL'],
  'liboqs-python': ['pq-other', 'Open Quantum Safe bindings'],
  'oqs': ['pq-other', 'Open Quantum Safe bindings'],
  'pqcrypto': ['pq-other', 'post-quantum primitives'],
  // Go
  'golang.org/x/crypto': ['info', 'x/crypto'],
  'github.com/cloudflare/circl': ['pq-other', 'CIRCL: ML-KEM, ML-DSA, hybrid KEMs'],
  'filippo.io/mlkem768': ['pq-other', 'ML-KEM-768'],
  'github.com/open-quantum-safe/liboqs-go': ['pq-other', 'Open Quantum Safe bindings'],
  'github.com/golang-jwt/jwt': ['info', 'JWT library: use WithValidMethods'],
  'github.com/golang-jwt/jwt/v4': ['info', 'JWT library: use WithValidMethods'],
  'github.com/golang-jwt/jwt/v5': ['info', 'JWT library: use WithValidMethods'],
  'github.com/dgrijalva/jwt-go': ['info', 'dgrijalva/jwt-go is archived with an unfixed audience-check CVE; use golang-jwt/jwt'],
  'github.com/go-jose/go-jose/v4': ['info', 'JOSE library'],
};

const hit = (file, line, name, version, direct) => {
  const [tier, note] = LIBS[name];
  return { file, line, kind: 'dependency', algorithm: name, detail: `${version || '?'}${direct ? '' : ' (transitive)'}`, tier, note };
};

export function detectDeps(file, text) {
  const b = basename(file);
  const out = [];
  const lines = text.split('\n');
  const lineOf = (needle) => Math.max(1, lines.findIndex((l) => l.includes(needle)) + 1);
  if (b === 'package.json') {
    let j; try { j = JSON.parse(text); } catch { return []; }
    for (const sec of ['dependencies', 'devDependencies', 'optionalDependencies']) {
      for (const [n, v] of Object.entries(j[sec] || {})) if (LIBS[n]) out.push(hit(file, lineOf(`"${n}"`), n, v, true));
    }
  } else if (b === 'package-lock.json') {
    let j; try { j = JSON.parse(text); } catch { return []; }
    const direct = new Set(Object.keys({ ...(j.packages?.['']?.dependencies || {}), ...(j.packages?.['']?.devDependencies || {}) }));
    for (const [k, v] of Object.entries(j.packages || {})) {
      const n = k.replace(/^.*node_modules\//, '');
      if (k && LIBS[n] && !direct.has(n)) out.push(hit(file, lineOf(`"${k}"`), n, v.version, false));
    }
  } else if (/^requirements.*\.txt$/.test(b)) {
    lines.forEach((l, i) => {
      const m = l.replace(/#.*/, '').trim().match(/^([A-Za-z0-9_.-]+)\s*(?:\[[^\]]*\])?\s*([<>=!~].*)?$/);
      if (m && LIBS[m[1].toLowerCase()]) out.push(hit(file, i + 1, m[1].toLowerCase(), (m[2] || '').trim(), true));
    });
  } else if (b === 'pyproject.toml') {
    lines.forEach((l, i) => {
      const m = l.match(/^\s*["']?([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*([<>=!~^][^"',]*)?["']?\s*[,=]?/);
      if (m && LIBS[m[1].toLowerCase()] && /["']|=/.test(l)) out.push(hit(file, i + 1, m[1].toLowerCase(), (m[2] || '').trim(), true));
    });
  } else if (b === 'go.mod') {
    lines.forEach((l, i) => {
      const m = l.replace(/\/\/.*/, '').trim().replace(/^require\s+/, '').match(/^(\S+)\s+(v\S+)/);
      if (m && LIBS[m[1]]) out.push(hit(file, i + 1, m[1], m[2], !/\/\/ indirect/.test(l)));
    });
  }
  return out;
}
