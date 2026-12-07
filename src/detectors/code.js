// crypto-inventory: ignore-file
// Heuristic detection of crypto API usage in JS/TS, Python, Go (and a few other languages).
import { basename } from 'node:path';
import { classify, normalizeCurve, CURVE_NOTES } from '../tiers.js';

const CODE_RE = /\.(m?[jt]sx?|cjs|py|go|java|kt|rs|rb|php|cs|swift|c|cc|cpp|h)$/i;

// Each rule: regex + function(match, nextLines, prevLines) -> { algorithm, curve?, bits?, api }
const RULES = [
  // Node: generateKeyPair(Sync)('ec' | 'ed25519' | 'rsa' ...)
  [/generateKeyPair(?:Sync)?\(\s*['"`](ec|ed25519|ed448|x25519|x448|rsa|rsa-pss|dsa|dh)['"`]/, (m, ctx) => {
    const curve = (ctx.match(/namedCurve\s*:\s*['"`]([\w-]+)['"`]/) || [])[1];
    const bits = +((ctx.match(/modulusLength\s*:\s*(\d+)/) || [])[1] || 0) || undefined;
    return { algorithm: m[1], curve, bits, api: `generateKeyPair('${m[1]}')` };
  }],
  [/createECDH\(\s*['"`]([\w-]+)['"`]/, (m) => ({ algorithm: 'ecdh', curve: m[1], api: 'crypto.createECDH' })],
  // WebCrypto / jose: { name: 'ECDSA', namedCurve: 'P-256' }
  [/namedCurve\s*:\s*['"`]([\w-]+)['"`]/, (m, ctx, prev) => /generateKeyPair/.test(prev) ? null : ({ algorithm: 'ec', curve: m[1], api: 'namedCurve' })],
  [/\bname\s*:\s*['"`](Ed25519|X25519|Ed448|X448)['"`]/, (m) => ({ algorithm: m[1].toLowerCase(), api: 'WebCrypto' })],
  // Python cryptography
  [/\bec\.(SECP256R1|SECP384R1|SECP521R1|SECP256K1|SECP224R1|BrainpoolP\w+)\b/, (m) => ({ algorithm: 'ec', curve: m[1].toLowerCase(), api: `ec.${m[1]}` })],
  [/\b(Ed25519|X25519|Ed448|X448)Private(?:Key)?\b/, (m) => ({ algorithm: m[1].toLowerCase(), api: `${m[1]}PrivateKey` })],
  [/rsa\.generate_private_key\([^)]*key_size\s*=\s*(\d+)/, (m) => ({ algorithm: 'rsa', bits: +m[1], api: 'rsa.generate_private_key' })],
  [/\bdsa\.generate_private_key\b|\bDSA\.generate\b/, () => ({ algorithm: 'dsa', api: 'DSA keygen' })],
  // Go
  [/\b(?:elliptic|ecdh)\.(P224|P256|P384|P521)\(\)/, (m) => ({ algorithm: 'ec', curve: 'P-' + m[1].slice(1), api: `${m[0]}` })],
  [/\becdh\.X25519\(\)/, () => ({ algorithm: 'x25519', api: 'ecdh.X25519()' })],
  [/\bed25519\.(GenerateKey|Sign|Verify|NewKeyFromSeed)\b/, (m) => ({ algorithm: 'ed25519', api: `ed25519.${m[1]}` })],
  [/\brsa\.GenerateKey\([^,]+,\s*(\d+)\)/, (m) => ({ algorithm: 'rsa', bits: +m[1], api: 'rsa.GenerateKey' })],
  [/\bcurve25519\.(X25519|ScalarMult)\b/, () => ({ algorithm: 'x25519', api: 'curve25519' })],
  // Post-quantum (positive). Hybrid key exchange first, then pure KEM, then PQ signatures.
  [/\b(X25519MLKEM768|X25519Kyber768Draft00|mlkem768x25519(?:-sha256)?|MLKEM768X25519|SecP256r1MLKEM768|SecP384r1MLKEM1024|sntrup761x25519(?:-sha512)?|x25519[_-]mlkem768)\b/i, (m) => ({ algorithm: 'hybrid-kex', curve: m[1], api: m[1] })],
  [/\b(mlkem\.(?:GenerateKey|NewDecapsulationKey|NewEncapsulationKey)(?:768|1024)|crypto\/mlkem|ML-?KEM-?(?:512|768|1024)|ml_kem_?\d*|MLKEM(?:512|768|1024)|Kyber\d+)\b/i, (m) => ({ algorithm: 'ml-kem', curve: m[1], api: m[1] })],
  [/\b(ML-?DSA-?(?:44|65|87)|ml_dsa_?\d*|MLDSA(?:44|65|87)|SLH-?DSA[\w-]*|slh_dsa\w*|Dilithium[2-5])\b/i, (m) => ({ algorithm: 'pq-signature', curve: m[1], api: m[1] })],
  // Bare curve names in string literals (catch-all, lower confidence)
  [/['"`](secp256k1|prime256v1|secp256r1|secp384r1|secp521r1|P-256|P-384|P-521|BN254|bn256|alt_bn128|BLS12-381|bls12_381)['"`]/, (m) => ({ algorithm: 'ec', curve: m[1], api: 'curve name literal' })],
  [/\b(bls12_381|bls12381|BLS12-381|bn254|BN254|alt_bn128|altbn128|bn128)\b/, (m) => ({ algorithm: 'ec', curve: m[1], api: 'pairing curve' })],
];

export const isCode = (file) => CODE_RE.test(basename(file));

export function detectCode(file, text) {
  if (!isCode(file)) return [];
  const out = [];
  const lines = text.split('\n');
  lines.forEach((l, i) => {
    if (l.length > 2000) return; // minified code
    const seen = new Set();
    for (const [re, fn] of RULES) {
      const m = l.match(re);
      if (!m) continue;
      const r = fn(m, lines.slice(i, i + 6).join('\n'), lines.slice(Math.max(0, i - 5), i + 1).join('\n'));
      if (!r) continue;
      const curve = r.curve ? normalizeCurve(r.curve) : /^(ed|x)\d+$/.test(r.algorithm) ? normalizeCurve(r.algorithm) : undefined;
      const key = `${r.algorithm}|${curve}`;
      if (r.algorithm === 'ml-kem' && [...seen].some((k) => k.startsWith('hybrid-kex|'))) continue;
      if (seen.has(key) || (curve && [...seen].some((s) => s.endsWith('|' + curve)))) continue;
      seen.add(key);
      out.push({
        file, line: i + 1, kind: 'code', algorithm: r.algorithm, detail: curve || (r.bits ? `${r.bits} bits` : ''),
        tier: classify({ algorithm: r.algorithm, curve, bits: r.bits }), note: CURVE_NOTES[curve] ? `${r.api}; ${CURVE_NOTES[curve]}` : r.api,
      });
    }
  });
  return out;
}
