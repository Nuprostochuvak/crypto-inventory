// crypto-inventory: ignore-file
import test from 'node:test';
import assert from 'node:assert/strict';
import { classify, curveTier, rsaTier, jwtTier, tlsProtocolTier, normalizeCurve, worst, isPQ, pqKind } from '../src/tiers.js';

test('curve aliases normalize', () => {
  for (const a of ['prime256v1', 'secp256r1', 'P-256', 'nistp256']) assert.equal(normalizeCurve(a), 'P-256');
  assert.equal(normalizeCurve('secp384r1'), 'P-384');
  assert.equal(normalizeCurve('bls12_381'), 'BLS12-381');
});

test('watch-ecc curves', () => {
  for (const c of ['P-256', 'prime256v1', 'secp256k1', 'X25519', 'Ed25519', 'EdDSA', 'BLS12-381', 'brainpoolP256r1']) {
    assert.equal(curveTier(c), 'watch-ecc', c);
  }
  assert.equal(classify({ algorithm: 'ed25519' }), 'watch-ecc');
  assert.equal(curveTier('BN254'), 'legacy'); assert.equal(curveTier('alt_bn128'), 'legacy');
  assert.equal(classify({ algorithm: 'x25519' }), 'watch-ecc');
});

test('ok-for-now: P-384, P-521, RSA >= 2048', () => {
  assert.equal(curveTier('secp384r1'), 'ok-for-now');
  assert.equal(curveTier('P-521'), 'ok-for-now');
  assert.equal(classify({ algorithm: 'rsa', bits: 3072 }), 'ok-for-now');
  assert.equal(rsaTier(4096), 'ok-for-now');
});

test('legacy: small RSA, DSA, SHA-1 signatures, old TLS', () => {
  assert.equal(classify({ algorithm: 'rsa', bits: 1024 }), 'legacy');
  assert.equal(classify({ algorithm: 'dsa' }), 'legacy');
  assert.equal(classify({ algorithm: 'ec', curve: 'P-384', sigHash: 'ecdsa-with-SHA1' }), 'legacy');
  assert.equal(classify({ algorithm: 'rsa', bits: 3072, sigHash: 'sha1WithRSAEncryption' }), 'legacy');
  for (const p of ['TLSv1', 'TLSv1.1', 'SSLv3', 'tls1.0', 'TLSv1.0']) assert.equal(tlsProtocolTier(p), 'legacy', p);
  for (const p of ['TLSv1.2', 'TLSv1.3', 'tls1.3']) assert.equal(tlsProtocolTier(p), 'info', p);
});

test('pq-hybrid detection', () => {
  for (const n of ['X25519MLKEM768', 'x25519_mlkem768', 'mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'ML-KEM-768']) assert.ok(isPQ(n), n);
  assert.equal(classify({ algorithm: 'ml-kem' }), 'pq-other');
  assert.equal(classify({ algorithm: 'hybrid-kex', curve: 'X25519MLKEM768' }), 'pq-hybrid');
  assert.equal(pqKind('mlkem768x25519-sha256'), 'hybrid-kex');
  assert.equal(pqKind('ML-DSA-65'), 'signature');
  assert.equal(pqKind('ML-KEM-768'), 'kem');
  assert.equal(curveTier('X25519MLKEM768'), 'pq-hybrid');
});

test('JWT algorithm tiers', () => {
  assert.equal(jwtTier('ES256'), 'watch-ecc');
  assert.equal(jwtTier('ES256K'), 'watch-ecc');
  assert.equal(jwtTier('EdDSA'), 'watch-ecc');
  assert.equal(jwtTier('ES384'), 'ok-for-now');
  assert.equal(jwtTier('ES512'), 'ok-for-now');
  assert.equal(jwtTier('RS256'), 'info');
  assert.equal(jwtTier('HS256'), 'info');
  assert.equal(jwtTier('none'), 'legacy');
});

test('worst picks the most severe tier', () => {
  assert.equal(worst(['info', 'ok-for-now', 'watch-ecc']), 'watch-ecc');
  assert.equal(worst(['pq-hybrid', 'legacy']), 'legacy');
  assert.equal(worst([]), 'info');
});
