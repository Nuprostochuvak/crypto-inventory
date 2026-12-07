// crypto-inventory: ignore-file
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync, rmSync, cpSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { scan } from '../src/scan.js';
import { toSarif, toCbom, makeBaseline, applyBaseline, fingerprint, algorithmsOf } from '../src/formats.js';

const FIX = new URL('./fixtures/', import.meta.url).pathname;
const CLI = new URL('../bin/crypto-inventory.js', import.meta.url).pathname;
const run = (...a) => spawnSync(process.execPath, [CLI, ...a], { encoding: 'utf8' });

test('SARIF: valid shape, one rule per tier, no info results, no key material', () => {
  const r = scan(FIX);
  const s = JSON.parse(toSarif(r));
  assert.equal(s.version, '2.1.0');
  const run0 = s.runs[0];
  assert.equal(run0.tool.driver.rules.length, 7);
  assert.ok(run0.results.length > 0);
  assert.ok(run0.results.every((x) => x.ruleId !== 'info' && x.locations[0].physicalLocation.region.startLine >= 1));
  assert.ok(run0.results.some((x) => x.level === 'error'));
  assert.ok(!JSON.stringify(s).includes('BEGIN'));
});

test('CBOM: CycloneDX 1.6 with algorithms, certificates, keys, protocols', () => {
  const c = JSON.parse(toCbom(scan(FIX)));
  assert.equal(c.bomFormat, 'CycloneDX'); assert.equal(c.specVersion, '1.6');
  const types = new Set(c.components.map((x) => x.cryptoProperties.assetType));
  for (const t of ['algorithm', 'certificate', 'related-crypto-material', 'protocol']) assert.ok(types.has(t), t);
  const refs = new Set(c.components.map((x) => x['bom-ref']));
  assert.equal(refs.size, c.components.length, 'unique bom-refs');
  const es256 = c.components.find((x) => x.name === 'ES256');
  assert.equal(es256.cryptoProperties.algorithmProperties.primitive, 'signature');
  assert.equal(es256.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel, 0);
  assert.ok(es256.evidence.occurrences.length >= 1);
  const priv = c.components.find((x) => x.cryptoProperties.relatedCryptoMaterialProperties?.type === 'private-key');
  assert.equal(priv.cryptoProperties.relatedCryptoMaterialProperties.state, 'compromised');
  assert.ok(!JSON.stringify(c).includes('BEGIN'));
});

test('CBOM algorithm mapping for PQ and TLS groups', () => {
  assert.deepEqual(algorithmsOf({ kind: 'tls-config', algorithm: 'ecdh-groups', detail: 'X25519MLKEM768, X25519' }).map((a) => [a.name, a.primitive]), [['X25519MLKEM768', 'kem'], ['X25519', 'key-agree']]);
  assert.equal(algorithmsOf({ kind: 'code', algorithm: 'ml-kem', detail: 'mlkem.GenerateKey768' })[0].name, 'ML-KEM-768');
});

test('baseline: unchanged tree has no new findings; a new key is new', () => {
  const r = scan(FIX);
  const b = makeBaseline(r.findings);
  assert.equal(applyBaseline(scan(FIX).findings, b).length, 0);
  const r2 = scan(FIX);
  r2.findings.push({ ...r2.findings[0], file: 'new/place.pem' });
  const fresh = applyBaseline(r2.findings, b);
  assert.equal(fresh.length, 1); assert.equal(fresh[0].file, 'new/place.pem');
  assert.equal(fingerprint({ ...r.findings[0], line: 999 }), fingerprint(r.findings[0]), 'line moves do not matter');
});

test('CLI: --write-baseline then --baseline exits 0; --sarif and --cbom write files', () => {
  const d = mkdtempSync(join(tmpdir(), 'ci-fmt-'));
  try {
    const src = join(d, 'src'); cpSync(FIX, src, { recursive: true });
    const b = join(d, 'b.json');
    assert.equal(run(src, '--write-baseline', b, '--no-color').status, 2);
    const ok = run(src, '--baseline', b, '--sarif', join(d, 'r.sarif'), '--cbom', join(d, 'c.json'), '--no-color');
    assert.equal(ok.status, 0, ok.stdout.slice(-300));
    assert.match(ok.stdout, /New vs baseline/);
    JSON.parse(readFileSync(join(d, 'r.sarif'), 'utf8')); JSON.parse(readFileSync(join(d, 'c.json'), 'utf8'));
    writeFileSync(join(src, 'leak.pem'), readFileSync(join(FIX, 'keys/rsa1024.pkcs1.pem')));
    assert.equal(run(src, '--baseline', b, '--no-color').status, 2);
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test('CLI: --prod-only and --test-path', () => {
  const d = mkdtempSync(join(tmpdir(), 'ci-ctx-'));
  try {
    cpSync(FIX, join(d, 'tests'), { recursive: true });
    const j = JSON.parse(run(d, '--json').stdout);
    assert.ok(j.findings.length > 0 && j.findings.every((f) => f.context === 'test'));
    assert.equal(JSON.parse(run(d, '--json', '--prod-only').stdout).findings.length, 0);
    assert.equal(run(d, '--prod-only').status, 0);
  } finally { rmSync(d, { recursive: true, force: true }); }
});
