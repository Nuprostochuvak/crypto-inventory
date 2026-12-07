// crypto-inventory: ignore-file
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { detectJwt } from '../src/detectors/jwt.js';
import { detectCode } from '../src/detectors/code.js';

const FX = new URL('./fixtures/', import.meta.url).pathname;
const read = (rel) => readFileSync(join(FX, rel), 'utf8');
const pick = (fs) => fs.map((f) => [f.line, f.algorithm, f.detail, f.tier]);

test('JWT: .env JWT_ALG=ES256', () => {
  assert.deepEqual(pick(detectJwt('app/.env', read('app/.env'))), [[2, 'ES256', 'P-256', 'watch-ecc']]);
});

test('JWT: jose setProtectedHeader({ alg: "ES256" }) in TS', () => {
  const fs = detectJwt('app/auth.ts', read('app/auth.ts'));
  assert.equal(fs.length, 1);
  assert.equal(fs[0].algorithm, 'ES256');
});

test('JWT: YAML RS256 / HS256 are info', () => {
  assert.deepEqual(pick(detectJwt('app/config.yaml', read('app/config.yaml'))), [[4, 'RS256', 'RSA (size from key)', 'info'], [6, 'HS256', 'hmac', 'info']]);
});

test('JWT: jsonwebtoken style and EdDSA / ES384', () => {
  const src = "jwt.sign(p, key, { algorithm: 'EdDSA' });\njwt.verify(t, k, { algorithms: ['ES384'] });\nconst x = 'PS256';";
  assert.deepEqual(pick(detectJwt('a.js', src)).map((r) => [r[1], r[3]]), [['EdDSA', 'watch-ecc'], ['ES384', 'ok-for-now'], ['PS256', 'info']]);
});

test('JWT: bare token without context is ignored; markdown not scanned', () => {
  assert.deepEqual(detectJwt('a.py', 'model_ES256 = 3'), []);
  assert.deepEqual(detectJwt('README.md', "alg: 'ES256'"), []);
});

test('code: TS generateKeyPairSync ec/rsa, curve via namedCurve on same or next lines', () => {
  const fs = detectCode('app/auth.ts', read('app/auth.ts'));
  assert.deepEqual(fs.map((f) => [f.algorithm, f.detail, f.tier]), [['ec', 'P-256', 'watch-ecc'], ['rsa', '1024 bits', 'legacy']]);
});

test('code: Python cryptography', () => {
  const fs = detectCode('app/keys.py', read('app/keys.py'));
  assert.deepEqual(fs.map((f) => [f.detail, f.tier]), [['P-256', 'watch-ecc'], ['P-384', 'ok-for-now'], ['Ed25519', 'watch-ecc'], ['3072 bits', 'ok-for-now']]);
});

test('code: Go elliptic.P256 and ed25519', () => {
  const fs = detectCode('app/main.go', read('app/main.go'));
  assert.deepEqual(fs.map((f) => [f.line, f.detail, f.tier]), [[12, 'P-256', 'watch-ecc'], [13, 'Ed25519', 'watch-ecc']]);
});

test('code: createECDH secp256k1, WebCrypto, pairing curves, ML-KEM', () => {
  const src = [
    "const e = crypto.createECDH('secp256k1');",
    "await subtle.generateKey({ name: 'Ed25519' }, true, ['sign']);",
    "import { bls12_381 } from '@noble/curves/bls12-381';",
    'k, _ := mlkem.GenerateKey768()',
    "crypto.generateKeyPairSync('x25519');",
  ].join('\n');
  const fs = detectCode('x.ts', src);
  assert.deepEqual(fs.map((f) => [f.line, f.detail || f.algorithm, f.tier]), [
    [1, 'secp256k1', 'watch-ecc'], [2, 'Ed25519', 'watch-ecc'], [3, 'BLS12-381', 'watch-ecc'], [4, 'mlkem.GenerateKey768', 'pq-other'], [5, 'X25519', 'watch-ecc'],
  ]);
});

test('code: non-code files are skipped', () => {
  assert.deepEqual(detectCode('notes.md', "createECDH('secp256k1')"), []);
});

test('BN254 / alt_bn128 is legacy with the Ethereum Foundation advisory', async () => {
  const { detectCode } = await import('../src/detectors/code.js');
  for (const src of ['const curve = bn254.G1;', 'from py_ecc import alt_bn128', 'use ark_bn254 as bn254;']) {
    const [f] = detectCode('x.ts', src);
    assert.ok(f, src); assert.equal(f.tier, 'legacy', src); assert.match(f.note, /Ethereum Foundation/);
  }
});
