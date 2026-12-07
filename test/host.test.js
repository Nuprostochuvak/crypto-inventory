// crypto-inventory: ignore-file
// --host against a local TLS server: chain root P-384 -> intermediate P-256 -> leaf P-384.
import test from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import { readFileSync } from 'node:fs';
import { checkHost, parseTarget } from '../src/host.js';
import { scan } from '../src/scan.js';

const F = new URL('./chain-fixtures/', import.meta.url).pathname;
const read = (f) => readFileSync(F + f, 'utf8');
const KEY = readFileSync(new URL('./tls-server-leaf.key.txt', import.meta.url), 'utf8');

function serve(ecdhCurve) {
  const srv = tls.createServer({ key: KEY, cert: read('leaf-p384.pem') + read('int-p256.pem'), ...(ecdhCurve ? { ecdhCurve } : {}) }, (s) => s.end());
  return new Promise((r) => srv.listen(0, '127.0.0.1', () => r(srv)));
}

test('parseTarget', () => {
  assert.deepEqual(parseTarget('https://example.com/path'), { host: 'example.com', port: 443 });
  assert.deepEqual(parseTarget('example.com:8443'), { host: 'example.com', port: 8443 });
  assert.deepEqual(parseTarget('[::1]:9000'), { host: '::1', port: 9000 });
});

test('files: a P-256 intermediate CA is legacy (Chrome 2027-03-15), a P-384 root is fine', () => {
  const r = scan(F);
  const int = r.findings.find((f) => f.file === 'int-p256.pem');
  assert.equal(int.tier, 'legacy'); assert.match(int.note, /2027-03-15/); assert.equal(int.ca, true);
  assert.equal(r.findings.find((f) => f.file === 'root-p384.pem').tier, 'ok-for-now');
});

test('--host: chain with P-256 intermediate, trusted via --ca-file, hybrid PQ on', async () => {
  const srv = await serve();
  try {
    const out = await checkHost(`127.0.0.1:${srv.address().port}`, { ca: read('root-p384.pem') });
    const chain = out.filter((f) => f.kind === 'tls-chain');
    assert.ok(chain.length >= 2);
    assert.match(chain[0].note, /^leaf;/);
    const int = chain.find((f) => /intermediate/.test(f.note));
    assert.equal(int.tier, 'legacy'); assert.match(int.note, /Chrome stops trusting/);
    assert.ok(!out.some((f) => f.algorithm === 'trust'), 'trusted with the extra CA');
    const hs = out.find((f) => f.kind === 'tls-handshake');
    if (/^3\.([5-9]|\d\d)/.test(process.versions.openssl)) assert.equal(hs.tier, 'pq-hybrid', hs.note);
    assert.ok(out.every((f) => f.context === 'live'));
  } finally { srv.close(); }
});

test('--host: server without hybrid groups is reported as such', async () => {
  if (!/^3\.([5-9]|\d\d)/.test(process.versions.openssl)) return;
  const srv = await serve('X25519:P-256');
  try {
    const hs = (await checkHost(`127.0.0.1:${srv.address().port}`)).find((f) => f.kind === 'tls-handshake');
    assert.equal(hs.tier, 'watch-ecc'); assert.match(hs.note, /did not accept/);
  } finally { srv.close(); }
});

test('--host: unreachable target is info, not a crash', async () => {
  const [f] = await checkHost('127.0.0.1:1', { timeout: 2000 });
  assert.equal(f.tier, 'info'); assert.equal(f.algorithm, 'connect');
});
