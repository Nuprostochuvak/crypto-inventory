// crypto-inventory: ignore-file
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { generateKeyPairSync } from 'node:crypto';
import { detectKeys } from '../src/detectors/keys.js';

const FX = new URL('./fixtures/', import.meta.url).pathname;
const scanFx = (rel, isText = true) => detectKeys(rel, readFileSync(join(FX, rel)), isText);
const byKind = (fs, kind) => fs.filter((f) => f.kind === kind);

test('PEM certificate: P-256 self-signed', () => {
  const [c] = byKind(scanFx('certs/p256-selfsigned.crt'), 'certificate');
  assert.equal(c.algorithm, 'ec');
  assert.equal(c.detail, 'P-256');
  assert.equal(c.tier, 'watch-ecc');
  assert.match(c.note, /sig=ecdsa-with-SHA256/);
  assert.match(c.note, /expires \d{4}-\d{2}-\d{2}/);
});

test('DER certificate is parsed from binary', () => {
  const [c] = scanFx('certs/p256.der', false);
  assert.equal(c.kind, 'certificate');
  assert.equal(c.detail, 'P-256');
});

test('certificate bundle: P-384 ok, RSA-1024/SHA-1 legacy', () => {
  const certs = byKind(scanFx('certs/bundle.pem'), 'certificate');
  assert.equal(certs.length, 2);
  assert.equal(certs[0].detail, 'P-384');
  assert.equal(certs[0].tier, 'ok-for-now');
  assert.equal(certs[1].detail, '1024 bits');
  assert.equal(certs[1].tier, 'legacy');
  assert.match(certs[1].note, /sha1WithRSAEncryption/);
  assert.ok(certs[1].line > 1, 'second cert line number');
});

test('RSA-3072 certificate is ok-for-now', () => {
  const [c] = scanFx('certs/rsa3072.crt');
  assert.equal(c.detail, '3072 bits');
  assert.equal(c.tier, 'ok-for-now');
});

test('private keys: PKCS#8, SEC1, PKCS#1 each produce a key finding plus a secret-exposure', () => {
  const cases = [
    ['keys/ec-p256.pkcs8.pem', 'P-256', 'watch-ecc'],
    ['keys/ec-p384.sec1.pem', 'P-384', 'ok-for-now'],
    ['keys/ed25519.pkcs8.pem', 'Ed25519', 'watch-ecc'],
    ['keys/rsa1024.pkcs1.pem', '1024 bits', 'legacy'],
  ];
  for (const [file, detail, tier] of cases) {
    const fs = scanFx(file);
    const [k] = byKind(fs, 'private-key');
    assert.equal(k.detail, detail, file);
    assert.equal(k.tier, tier, file);
    assert.equal(byKind(fs, 'private-key-exposure')[0].tier, 'secret-exposure', file);
  }
});

test('public key PEM (SPKI)', () => {
  const [k] = scanFx('keys/rsa3072.pub.pem');
  assert.equal(k.kind, 'public-key');
  assert.equal(k.detail, '3072 bits');
});

test('OpenSSH private key parsed without ssh-keygen', () => {
  const fs = scanFx('ssh/id_ed25519');
  const [k] = byKind(fs, 'private-key');
  assert.equal(k.algorithm, 'ed25519');
  assert.match(k.note, /SHA256:/);
  assert.equal(byKind(fs, 'private-key-exposure').length, 1);
  // fingerprint matches the .pub file
  const [pub] = scanFx('ssh/id_ed25519.pub');
  assert.equal(k.note.split('; ')[1], pub.note.split(' ')[1]);
});

test('SSH public keys: ecdsa-sha2-nistp256, ssh-rsa sizes', () => {
  const fs = scanFx('ssh/authorized_keys');
  assert.deepEqual(fs.map((f) => [f.detail, f.tier]), [['P-256', 'watch-ecc'], ['3072 bits', 'ok-for-now'], ['1024 bits', 'legacy']]);
});

test('never outputs private key material', () => {
  for (const file of ['keys/ec-p256.pkcs8.pem', 'keys/rsa1024.pkcs1.pem', 'ssh/id_ed25519', 'keys/ed25519.pkcs8.pem']) {
    const pem = readFileSync(join(FX, file), 'utf8');
    const body = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
    const out = JSON.stringify(scanFx(file));
    // no 20-char chunk of the base64 body may appear in output
    for (let i = 0; i + 20 <= body.length; i += 20) assert.ok(!out.includes(body.slice(i, i + 20)), `${file} leaked`);
    assert.ok(!out.includes('BEGIN'), 'no PEM armor in output');
  }
});

test('freshly generated key in a temp dir (no openssl needed)', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ci-test-'));
  try {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
    writeFileSync(join(dir, 'k.pem'), privateKey.export({ type: 'pkcs8', format: 'pem' }));
    const fs = detectKeys('k.pem', readFileSync(join(dir, 'k.pem')), true);
    assert.equal(byKind(fs, 'private-key')[0].detail, 'secp256k1');
    assert.equal(byKind(fs, 'private-key')[0].tier, 'watch-ecc');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('PEM markers around placeholders are not findings', () => {
  assert.deepEqual(detectKeys('gen.js', Buffer.from('`-----BEGIN OPENSSH PRIVATE KEY-----\n${b64}\n-----END OPENSSH PRIVATE KEY-----`'), true), []);
});

test('keystore files are flagged without parsing', () => {
  const [f] = detectKeys('prod.p12', Buffer.from([0, 1, 2]), false);
  assert.equal(f.tier, 'secret-exposure');
});

test('garbage between PEM markers yields a parse-error, not a crash', () => {
  const fs = detectKeys('x.pem', Buffer.from(`-----BEGIN CERTIFICATE-----\n${'A'.repeat(80)}\n-----END CERTIFICATE-----\n`), true);
  assert.equal(fs[0].kind, 'parse-error');
});

test('EC curve read from SPKI DER; binary curves are legacy and do not crash', async () => {
  const { ecCurveFromSpki } = await import('../src/detectors/keys.js');
  const { curveTier } = await import('../src/tiers.js');
  const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  assert.equal(ecCurveFromSpki(publicKey.export({ type: 'spki', format: 'der' })), 'P-256');
  // id-ecPublicKey followed by the sect163k1 OID (1.3.132.0.1), as in pyca test vectors
  const der = Buffer.from('3040301006072a8648ce3d020106052b81040001032c00', 'hex');
  assert.equal(ecCurveFromSpki(der), 'sect163k1');
  assert.equal(curveTier('sect163k1'), 'legacy');
  assert.equal(ecCurveFromSpki(Buffer.from('300d06072a8648ce3d02013002', 'hex')), 'explicit-params');
});
