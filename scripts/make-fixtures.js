// crypto-inventory: ignore-file
// Regenerates FAKE test keys/certs under test/fixtures. Keys: node:crypto. Certs: openssl if available.
// Usage: node scripts/make-fixtures.js
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', 'test', 'fixtures');
const w = (rel, data, mode) => {
  mkdirSync(dirname(join(root, rel)), { recursive: true });
  writeFileSync(join(root, rel), data, mode ? { mode } : undefined);
};

// --- PEM keys ---
const p256 = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const p384 = generateKeyPairSync('ec', { namedCurve: 'P-384' });
const ed = generateKeyPairSync('ed25519');
const rsa1024 = generateKeyPairSync('rsa', { modulusLength: 1024 });
const rsa3072 = generateKeyPairSync('rsa', { modulusLength: 3072 });
w('keys/ec-p256.pkcs8.pem', p256.privateKey.export({ type: 'pkcs8', format: 'pem' }));
w('keys/ec-p384.sec1.pem', p384.privateKey.export({ type: 'sec1', format: 'pem' }));
w('keys/ed25519.pkcs8.pem', ed.privateKey.export({ type: 'pkcs8', format: 'pem' }));
w('keys/rsa1024.pkcs1.pem', rsa1024.privateKey.export({ type: 'pkcs1', format: 'pem' }));
w('keys/rsa3072.pub.pem', rsa3072.publicKey.export({ type: 'spki', format: 'pem' }));

// --- SSH wire format helpers ---
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const sstr = (x) => { const b = Buffer.from(x); return Buffer.concat([u32(b.length), b]); };
const mpint = (b64url) => { let b = Buffer.from(b64url, 'base64url'); if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]); return sstr(b); };
const jwk = (k) => k.export({ format: 'jwk' });

const edJ = jwk(ed.privateKey);
const edPub = Buffer.concat([sstr('ssh-ed25519'), sstr(Buffer.from(edJ.x, 'base64url'))]);
const p256J = jwk(p256.publicKey);
const ecPub = Buffer.concat([sstr('ecdsa-sha2-nistp256'), sstr('nistp256'),
  sstr(Buffer.concat([Buffer.from([4]), Buffer.from(p256J.x, 'base64url'), Buffer.from(p256J.y, 'base64url')]))]);
const rsaPub = (k) => { const j = jwk(k.publicKey); return Buffer.concat([sstr('ssh-rsa'), mpint(j.e), mpint(j.n)]); };

// Unencrypted openssh-key-v1 container for the Ed25519 key (built by hand; no ssh-keygen needed).
const check = randomBytes(4);
let priv = Buffer.concat([check, check, sstr('ssh-ed25519'), sstr(Buffer.from(edJ.x, 'base64url')),
  sstr(Buffer.concat([Buffer.from(edJ.d, 'base64url'), Buffer.from(edJ.x, 'base64url')])), sstr('fake-test-key@crypto-inventory')]);
for (let i = 1; priv.length % 8; i++) priv = Buffer.concat([priv, Buffer.from([i])]);
const container = Buffer.concat([Buffer.from('openssh-key-v1\0'), sstr('none'), sstr('none'), sstr(''), u32(1), sstr(edPub), sstr(priv)]);
const b64 = container.toString('base64').match(/.{1,70}/g).join('\n');
w('ssh/id_ed25519', `-----BEGIN OPENSSH PRIVATE KEY-----\n${b64}\n-----END OPENSSH PRIVATE KEY-----\n`, 0o600);
w('ssh/id_ed25519.pub', `ssh-ed25519 ${edPub.toString('base64')} fake-test-key@crypto-inventory\n`);
w('ssh/authorized_keys', [
  `ecdsa-sha2-nistp256 ${ecPub.toString('base64')} fake-p256@example.test`,
  `ssh-rsa ${rsaPub(rsa3072).toString('base64')} fake-rsa3072@example.test`,
  `ssh-rsa ${rsaPub(rsa1024).toString('base64')} fake-rsa1024@example.test`, ''].join('\n'));

// --- Certificates (needs openssl; existing committed certs are kept otherwise) ---
function cert(key, subj, digest = 'sha256') {
  const dir = join(tmpdir(), `ci-fixture-${process.pid}`);
  mkdirSync(dir, { recursive: true });
  const kf = join(dir, 'k.pem');
  writeFileSync(kf, key.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  try {
    return execFileSync('openssl', ['req', '-x509', '-new', '-key', kf, '-subj', subj, '-days', '3650', `-${digest}`], { stdio: ['ignore', 'pipe', 'ignore'] }).toString();
  } finally { rmSync(dir, { recursive: true, force: true }); }
}
try {
  const p256Cert = cert(p256.privateKey, '/CN=fake-p256.example.test');
  w('certs/p256-selfsigned.crt', p256Cert);
  w('certs/p256.der', Buffer.from(p256Cert.replace(/-----[^-]+-----|\s/g, ''), 'base64'));
  w('certs/rsa3072.crt', cert(rsa3072.privateKey, '/CN=fake-rsa3072.example.test'));
  w('certs/bundle.pem', cert(p384.privateKey, '/CN=fake-p384.example.test', 'sha384') + cert(rsa1024.privateKey, '/CN=fake-rsa1024-sha1.example.test', 'sha1'));
  console.log('certs regenerated with openssl');
} catch (e) {
  console.log(`openssl unavailable (${e.code || e.message}); keeping existing certs`);
}
console.log(`fixtures written to ${root}`);
