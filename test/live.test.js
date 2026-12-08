// crypto-inventory: ignore-file
// --ssh and --oidc against local fake servers.
import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import http from 'node:http';
import { generateKeyPairSync } from 'node:crypto';
import { checkSsh, parseKexinit } from '../src/ssh.js';
import { checkOidc, discoveryUrl } from '../src/oidc.js';

function kexinitPacket(lists) {
  const parts = [Buffer.from([20]), Buffer.alloc(16, 7)];
  const all = [...lists, ...Array(10 - lists.length).fill([])];
  for (const l of all) { const s = Buffer.from(l.join(',')); const n = Buffer.alloc(4); n.writeUInt32BE(s.length); parts.push(n, s); }
  parts.push(Buffer.from([0]), Buffer.alloc(4)); // first_kex_packet_follows + reserved
  const payload = Buffer.concat(parts);
  const pad = 8 - ((payload.length + 5) % 8) + 4;
  const len = Buffer.alloc(4); len.writeUInt32BE(payload.length + pad + 1);
  return Buffer.concat([len, Buffer.from([pad]), payload, Buffer.alloc(pad)]);
}

function fakeSsh(kex, hostKey) {
  const srv = net.createServer((s) => {
    s.write('SSH-2.0-OpenSSH_9.9 fake\r\n');
    s.once('data', () => s.write(kexinitPacket([kex, hostKey, ['aes256-gcm@openssh.com'], ['aes256-gcm@openssh.com'], ['hmac-sha2-256'], ['hmac-sha2-256'], ['none'], ['none']])));
    s.on('error', () => {});
  });
  return new Promise((r) => srv.listen(0, '127.0.0.1', () => r(srv)));
}

test('parseKexinit', () => {
  const p = kexinitPacket([['curve25519-sha256'], ['ssh-ed25519']]);
  const k = parseKexinit(p.subarray(5));
  assert.deepEqual(k.kex, ['curve25519-sha256']); assert.deepEqual(k.hostKey, ['ssh-ed25519']);
});

test('--ssh: hybrid PQ kex is reported, legacy algorithms flagged', async () => {
  const srv = await fakeSsh(['mlkem768x25519-sha256', 'sntrup761x25519-sha512@openssh.com', 'curve25519-sha256', 'diffie-hellman-group14-sha1', 'ext-info-s'], ['ssh-ed25519', 'ssh-rsa']);
  try {
    const out = await checkSsh(`127.0.0.1:${srv.address().port}`);
    const kex = out.find((f) => f.algorithm === 'kexalgorithms');
    assert.equal(kex.tier, 'pq-hybrid'); assert.match(kex.note, /OpenSSH_9\.9/); assert.ok(!/ext-info/.test(kex.detail));
    assert.ok(out.some((f) => f.tier === 'legacy' && /group14-sha1/.test(f.detail) && /ssh-rsa/.test(f.detail)));
  } finally { srv.close(); }
});

test('--ssh: no PQ kex', async () => {
  const srv = await fakeSsh(['curve25519-sha256', 'ecdh-sha2-nistp256'], ['ecdsa-sha2-nistp256']);
  try {
    const kex = (await checkSsh(`127.0.0.1:${srv.address().port}`)).find((f) => f.algorithm === 'kexalgorithms');
    assert.equal(kex.tier, 'watch-ecc'); assert.match(kex.note, /no hybrid/);
  } finally { srv.close(); }
});

test('--ssh: closed port is info', async () => {
  const [f] = await checkSsh('127.0.0.1:1', { timeout: 2000 });
  assert.equal(f.tier, 'info');
});

test('discoveryUrl', () => {
  assert.equal(discoveryUrl('accounts.example.com'), 'https://accounts.example.com/.well-known/openid-configuration');
  assert.equal(discoveryUrl('https://id.example.com/realms/x/'), 'https://id.example.com/realms/x/.well-known/openid-configuration');
});

test('--oidc: algorithms and JWKS keys, including a leaked symmetric key and alg none', async () => {
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' });
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'jwk' });
  let base;
  const srv = http.createServer((req, res) => {
    res.setHeader('content-type', 'application/json');
    if (req.url === '/.well-known/openid-configuration') return res.end(JSON.stringify({ issuer: base, jwks_uri: `${base}/jwks`, id_token_signing_alg_values_supported: ['RS256', 'ES256', 'none'] }));
    if (req.url === '/jwks') return res.end(JSON.stringify({ keys: [{ ...ec, kid: 'e1', use: 'sig', alg: 'ES256' }, { ...rsa, kid: 'r1', alg: 'RS256' }, { kty: 'oct', k: 'c2VjcmV0', kid: 'oops' }] }));
    res.statusCode = 404; res.end('{}');
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const out = await checkOidc(base);
    const algs = Object.fromEntries(out.filter((f) => f.kind === 'oidc-alg').map((f) => [f.algorithm, f.tier]));
    assert.deepEqual(algs, { RS256: 'info', ES256: 'watch-ecc', none: 'legacy' });
    const keys = out.filter((f) => f.kind === 'jwks-key');
    assert.equal(keys.length, 3);
    assert.equal(keys.find((f) => /P-256/.test(f.detail)).tier, 'watch-ecc');
    assert.match(keys.find((f) => f.algorithm === 'rsa').detail, /^2048 bits/);
    assert.equal(keys.find((f) => f.algorithm === 'oct').tier, 'secret-exposure');
    assert.ok(!JSON.stringify(out).includes('c2VjcmV0'), 'never prints key material');
  } finally { srv.close(); }
});
