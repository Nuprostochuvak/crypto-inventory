// crypto-inventory: ignore-file
import test from 'node:test';
import assert from 'node:assert/strict';
import { detectGoMod, detectGoTls } from '../src/detectors/golang.js';
import { detectTomlTls, detectTls, curvesFinding } from '../src/detectors/tls.js';

test('go.mod: Go 1.24+ default is hybrid PQ', () => {
  const [f] = detectGoMod('go.mod', 'module x\n\ngo 1.24.2\n');
  assert.equal(f.tier, 'pq-hybrid'); assert.equal(f.kind, 'tls-default'); assert.equal(f.line, 3);
});
test('go.mod: GODEBUG defaults follow the go line, not the toolchain line', () => {
  assert.equal(detectGoMod('go.mod', 'go 1.22\ntoolchain go1.25.1\n')[0].tier, 'watch-ecc');
});
test('go.mod: godebug default=go1.22 overrides a newer go line', () => {
  assert.equal(detectGoMod('go.mod', 'go 1.25\n\ngodebug (\n\tdefault=go1.22\n)\n')[0].tier, 'watch-ecc');
  assert.equal(detectGoMod('go.mod', 'go 1.25\ngodebug default=go1.22\n')[0].tier, 'watch-ecc');
});
test('go.mod: Go 1.21 has no hybrid default; 1.23 is draft Kyber', () => {
  assert.equal(detectGoMod('go.mod', 'go 1.21\n')[0].tier, 'watch-ecc');
  assert.match(detectGoMod('go.mod', 'go 1.23\n')[0].detail, /Kyber/);
});
test('go.mod: godebug tlsmlkem=0 turns it off', () => {
  const [f] = detectGoMod('go.mod', 'go 1.24\n\ngodebug (\n\ttlsmlkem=0\n)\n');
  assert.equal(f.tier, 'watch-ecc'); assert.equal(f.line, 4);
});
test('go.mod: other file names ignored', () => {
  assert.deepEqual(detectGoMod('go.sum', 'go 1.24'), []);
});

test('go: CurvePreferences multi-line literal without hybrid', () => {
  const src = 'cfg := &tls.Config{\n\tCurvePreferences: []tls.CurveID{\n\t\ttls.X25519,\n\t\ttls.CurveP256,\n\t},\n}\n';
  const [f] = detectGoTls('srv.go', src);
  assert.equal(f.detail, 'X25519, P-256'); assert.equal(f.tier, 'watch-ecc'); assert.equal(f.line, 2);
  assert.match(f.note, /turns off the Go 1.24\+ default/);
});
test('go: CurvePreferences with X25519MLKEM768 is pq-hybrid', () => {
  const [f] = detectGoTls('srv.go', 'c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}\n');
  assert.equal(f.tier, 'pq-hybrid');
});
test('go: CurvePreferences from a variable is info', () => {
  assert.equal(detectGoTls('srv.go', 'CurvePreferences: curves,\n')[0].tier, 'info');
});

test('toml: Traefik curvePreferences', () => {
  const [f] = detectTomlTls('traefik.toml', '[tls.options.default]\n  curvePreferences = [\n    "CurveP521",\n    "CurveP384",\n  ]\n');
  assert.equal(f.detail, 'P-521, P-384'); assert.equal(f.tier, 'ok-for-now');
});

test('Caddyfile with TLS and no curve list is hybrid by default', () => {
  const [f] = detectTls('Caddyfile', 'example.com {\n tls me@example.com\n}\n');
  assert.equal(f.tier, 'pq-hybrid');
});
test('OpenSSL 3.5 tuple syntax', () => {
  assert.equal(curvesFinding('x', 1, '?*X25519MLKEM768 / ?*X25519:?secp256r1', 'openssl').tier, 'pq-hybrid');
});
