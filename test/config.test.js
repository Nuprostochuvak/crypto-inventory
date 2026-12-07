// crypto-inventory: ignore-file
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { detectTls } from '../src/detectors/tls.js';
import { detectSshConfig, sshAlgTier } from '../src/detectors/sshconfig.js';

const FX = new URL('./fixtures/', import.meta.url).pathname;
const read = (rel) => readFileSync(join(FX, rel), 'utf8');
const find = (fs, alg) => fs.find((f) => f.algorithm === alg);

test('nginx: legacy protocols, curves without PQ', () => {
  const fs = detectTls('config/nginx.conf', read('config/nginx.conf'));
  assert.equal(find(fs, 'tls-protocols').tier, 'legacy');
  const g = find(fs, 'ecdh-groups');
  assert.equal(g.tier, 'watch-ecc');
  assert.equal(g.detail, 'X25519, P-256, P-384');
  assert.match(g.note, /no hybrid PQ group/);
  assert.equal(find(fs, 'tls-ciphers').tier, 'info', '!MD5 is an exclusion, not weak');
});

test('nginx: hybrid PQ group is a positive finding', () => {
  const fs = detectTls('config/nginx-pq.conf', read('config/nginx-pq.conf'));
  assert.equal(find(fs, 'ecdh-groups').tier, 'pq-hybrid');
  assert.equal(find(fs, 'tls-protocols').tier, 'info');
});

test('nginx without ssl_ecdh_curve reports library defaults', () => {
  const fs = detectTls('nginx.conf', 'server {\n ssl_certificate /x.crt;\n}\n');
  assert.equal(fs[0].detail, 'server default');
  assert.equal(fs[0].tier, 'watch-ecc');
});

test('source and docs under an nginx/caddy directory are not treated as server configs', () => {
  const src = 'package x\nimport "crypto/tls"\nvar c tls.Config\n';
  assert.equal(detectTls('modules/caddytls/connpolicy.go', src).length, 0);
  assert.equal(detectTls('docs/migrate/nginx-to-traefik.md', 'ssl_certificate /x.crt; tls\n').length, 0);
  assert.equal(detectTls('nginx/sites-available/default', 'server {\n ssl_certificate /x.crt;\n}\n')[0].detail, 'server default');
});

test('Caddy and HAProxy', () => {
  const caddy = detectTls('config/Caddyfile', read('config/Caddyfile'));
  assert.equal(find(caddy, 'ecdh-groups').detail, 'X25519, P-256');
  assert.equal(find(caddy, 'tls-protocols').tier, 'info');
  const ha = detectTls('config/haproxy.cfg', read('config/haproxy.cfg'));
  assert.equal(find(ha, 'ecdh-groups').tier, 'watch-ecc');
  assert.equal(find(ha, 'tls-ciphers').tier, 'legacy');
  assert.equal(find(ha, 'tls-protocols').tier, 'legacy');
});

test('Node tls options: ecdhCurve and minVersion', () => {
  const fs = detectTls('server.ts', "tls.createServer({ ecdhCurve: 'X25519MLKEM768:X25519', minVersion: 'TLSv1' })");
  assert.equal(find(fs, 'ecdh-groups').tier, 'pq-hybrid');
  assert.equal(find(fs, 'tls-protocols').tier, 'legacy');
});

test('sshd_config: no PQ kex flagged, host keys, algorithms', () => {
  const fs = detectSshConfig('config/sshd_config', read('config/sshd_config'));
  const kex = find(fs, 'KexAlgorithms');
  assert.equal(kex.tier, 'watch-ecc');
  assert.match(kex.note, /mlkem768x25519-sha256/);
  assert.deepEqual(fs.filter((f) => f.algorithm === 'host-key-file').map((f) => f.tier), ['watch-ecc', 'watch-ecc', 'ok-for-now']);
  assert.equal(find(fs, 'HostKeyAlgorithms').tier, 'watch-ecc');
});

test('ssh_config with mlkem/sntrup is pq-hybrid', () => {
  const fs = detectSshConfig('config/ssh_config', read('config/ssh_config'));
  assert.equal(find(fs, 'KexAlgorithms').tier, 'pq-hybrid');
});

test('sshd_config without KexAlgorithms gets an info note', () => {
  const fs = detectSshConfig('/etc/ssh/sshd_config', 'Port 22\n');
  assert.equal(fs[0].tier, 'info');
  assert.match(fs[0].note, /defaults depend on OpenSSH version/);
});

test('ssh algorithm tiers', () => {
  assert.equal(sshAlgTier('ssh-rsa'), 'legacy');
  assert.equal(sshAlgTier('ssh-dss'), 'legacy');
  assert.equal(sshAlgTier('diffie-hellman-group1-sha1'), 'legacy');
  assert.equal(sshAlgTier('rsa-sha2-512'), 'ok-for-now');
  assert.equal(sshAlgTier('ecdsa-sha2-nistp384'), 'ok-for-now');
  assert.equal(sshAlgTier('curve25519-sha256'), 'watch-ecc');
  assert.equal(sshAlgTier('mlkem768x25519-sha256'), 'pq-hybrid');
});

test('non-config files are ignored by config detectors', () => {
  assert.deepEqual(detectTls('README.md', 'ssl_protocols TLSv1;'), []);
  assert.deepEqual(detectSshConfig('notes.txt', 'KexAlgorithms curve25519-sha256'), []);
});

test('yaml: Envoy Gateway ecdhCurves with hybrid PQ is pq-hybrid', async () => {
  const { detectYamlTls } = await import('../src/detectors/tls.js');
  const fs = detectYamlTls('config/k8s/envoy-gateway.yaml', read('config/k8s/envoy-gateway.yaml'));
  assert.equal(fs.length, 1);
  assert.equal(fs[0].tier, 'pq-hybrid');
  assert.match(fs[0].note, /envoy-gateway: hybrid PQ group present/);
});

test('yaml: Traefik block-list curvePreferences without PQ is watch-ecc', async () => {
  const { detectYamlTls } = await import('../src/detectors/tls.js');
  const fs = detectYamlTls('config/k8s/traefik.yml', read('config/k8s/traefik.yml'));
  assert.equal(fs.length, 1);
  assert.equal(fs[0].tier, 'watch-ecc');
  assert.match(fs[0].note, /traefik: no hybrid PQ group/);
});
