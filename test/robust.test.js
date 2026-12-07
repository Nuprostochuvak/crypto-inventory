// crypto-inventory: ignore-file
// Mutated keys and certificates must never crash the scanner (Node can abort the process on
// some malformed or exotic keys, which no try/catch can stop), so this runs the real CLI.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';

const CLI = new URL('../bin/crypto-inventory.js', import.meta.url).pathname;
const FIX = new URL('./fixtures/', import.meta.url).pathname;

function* pems() {
  for (const [t, o] of [['ec', { namedCurve: 'P-256' }], ['ec', { namedCurve: 'secp256k1' }], ['rsa', { modulusLength: 1024 }], ['ed25519', {}], ['x25519', {}], ['dsa', { modulusLength: 1024, divisorLength: 160 }]]) {
    const { publicKey, privateKey } = generateKeyPairSync(t, o);
    yield publicKey.export({ type: 'spki', format: 'pem' });
    yield privateKey.export({ type: 'pkcs8', format: 'pem' });
  }
  const walk = (d) => readdirSync(d, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? walk(join(d, e.name)) : [join(d, e.name)]);
  for (const f of walk(FIX)) { const s = readFileSync(f, 'utf8'); if (s.includes('-----BEGIN')) yield s; }
}

function mutate(pem, seed) {
  const m = pem.match(/(-----BEGIN [A-Z0-9 ]+-----)([\s\S]*?)(-----END [A-Z0-9 ]+-----)/);
  if (!m) return pem;
  const der = Buffer.from(m[2].replace(/\s+/g, ''), 'base64');
  let r = seed * 2654435761 >>> 0;
  const rnd = (n) => (r = (r * 1103515245 + 12345) >>> 0) % n;
  const op = seed % 3;
  if (op === 0) der[rnd(der.length)] ^= 1 << rnd(8);
  const out = op === 1 ? der.subarray(0, rnd(der.length)) : der;
  if (op === 2) for (let i = 0; i < 4; i++) out[rnd(out.length)] = rnd(256);
  return `${m[1]}\n${out.toString('base64').replace(/(.{64})/g, '$1\n')}\n${m[3]}\n`;
}

test('scanner survives 300 mutated keys and certificates', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ci-fuzz-'));
  try {
    const src = [...pems()];
    for (let i = 0; i < 300; i++) writeFileSync(join(dir, `k${i}.pem`), mutate(src[i % src.length], i + 1));
    const r = spawnSync(process.execPath, [CLI, dir, '--json'], { encoding: 'utf8', maxBuffer: 64 << 20 });
    assert.ok(r.status === 0 || r.status === 2, `exit ${r.status} signal ${r.signal}: ${r.stderr.slice(0, 300)}`);
    const j = JSON.parse(r.stdout);
    assert.equal(j.files, 300);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
