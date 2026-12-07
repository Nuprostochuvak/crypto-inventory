// crypto-inventory: ignore-file
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, mkdirSync, symlinkSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { scan, exitCodeFor } from '../src/scan.js';

const BIN = new URL('../bin/crypto-inventory.js', import.meta.url).pathname;
const FX = new URL('./fixtures/', import.meta.url).pathname;
const run = (...args) => spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8' });
const tmp = () => mkdtempSync(join(tmpdir(), 'ci-cli-'));

test('fixtures: exit 2 (secrets + legacy), every tier represented', () => {
  const r = run(FX, '--json');
  assert.equal(r.status, 2);
  const j = JSON.parse(r.stdout);
  for (const t of ['secret-exposure', 'legacy', 'watch-ecc', 'ok-for-now', 'pq-hybrid', 'info']) assert.ok(j.summary[t] > 0, t);
  assert.ok(!r.stdout.includes('PRIVATE KEY-----'), 'no key armor in output');
});

test('clean tree exits 0; table output', () => {
  const d = tmp();
  try {
    writeFileSync(join(d, 'app.py'), 'k = ec.generate_private_key(ec.SECP384R1())\n');
    const r = run(d, '--no-color');
    assert.equal(r.status, 0);
    assert.match(r.stdout, /ok-for-now\s+code\s+ec\s+P-384/);
    assert.match(r.stdout, /Scanned 1 files, 1 findings/);
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test('--md writes report with summary and what-to-do section', () => {
  const d = tmp();
  try {
    const md = join(d, 'r.md');
    run(FX, '--md', md);
    const s = readFileSync(md, 'utf8');
    assert.match(s, /## Summary/);
    assert.match(s, /\| secret-exposure \| \d+ \|/);
    assert.match(s, /## What to do this week/);
    assert.match(s, /hybrid key exchange/);
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test('default ignores, --ignore glob, size cap, symlink outside root', () => {
  const d = tmp();
  const outside = tmp();
  try {
    mkdirSync(join(d, 'node_modules', 'x'), { recursive: true });
    writeFileSync(join(d, 'node_modules', 'x', 'a.go'), 'elliptic.P256()\n');
    mkdirSync(join(d, 'vendor'));
    writeFileSync(join(d, 'vendor', 'b.go'), 'elliptic.P256()\n');
    writeFileSync(join(d, 'big.go'), 'elliptic.P256()\n' + 'x'.repeat(5000));
    writeFileSync(join(outside, 'secret.go'), 'elliptic.P256()\n');
    symlinkSync(outside, join(d, 'link'));
    writeFileSync(join(d, 'ok.go'), 'ed25519.GenerateKey(nil)\n');
    const r = scan(d, { ignore: ['vendor/**'], maxSize: 1000 });
    assert.deepEqual(r.findings.map((f) => f.file), ['ok.go']);
    assert.ok(r.skipped.some((s) => s.file === 'big.go'));
    assert.ok(r.skipped.some((s) => /symlink outside root/.test(s.reason)));
  } finally { rmSync(d, { recursive: true, force: true }); rmSync(outside, { recursive: true, force: true }); }
});

test('single file path works', () => {
  const r = scan(join(FX, 'app', 'main.go'));
  assert.equal(r.files, 1);
  assert.equal(r.findings[0].file, 'main.go');
});

test('exit code logic', () => {
  assert.equal(exitCodeFor({ 'secret-exposure': 0, legacy: 0, 'watch-ecc': 9 }), 0);
  assert.equal(exitCodeFor({ 'secret-exposure': 1, legacy: 0 }), 2);
  assert.equal(exitCodeFor({ 'secret-exposure': 0, legacy: 1 }), 2);
});

test('usage errors exit 1', () => {
  assert.equal(run().status, 1);
  assert.equal(run('/definitely/not/here').status, 1);
  assert.equal(run(FX, '--bogus').status, 1);
  assert.equal(run('--help').status, 0);
});
