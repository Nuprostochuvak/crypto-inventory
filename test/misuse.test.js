// crypto-inventory: ignore-file
import test from 'node:test';
import assert from 'node:assert/strict';
import { scan } from '../src/scan.js';

const F = new URL('./misuse-fixtures/', import.meta.url).pathname;
const r = scan(F);
const byFile = (f) => r.findings.filter((x) => x.file === f);
const ids = (f, kind = 'misuse') => byFile(f).filter((x) => x.kind === kind).map((x) => `${x.algorithm}:${x.line}`).sort();

test('JS misuse rules', () => {
  assert.deepEqual(ids('bad.js'), ['ecb-mode:5', 'fast-hash-password:8', 'insecure-random:9', 'jwt-hardcoded-secret:14', 'jwt-verify-no-algorithms:10', 'static-iv:6', 'tls-verify-disabled:4', 'weak-pbkdf2:7'].sort());
  const s = byFile('bad.js').find((x) => x.algorithm === 'jwt-hardcoded-secret');
  assert.equal(s.tier, 'secret-exposure'); assert.ok(!JSON.stringify(s).includes('super-secret'), 'secret value never printed');
  assert.ok(byFile('bad.js').every((x) => x.kind !== 'misuse' || x.source));
});

test('JS: correct usage, comments and suppressed lines are clean', () => {
  assert.deepEqual(ids('good.js'), []);
  const sup = r.suppressed.filter((x) => x.file === 'good.js');
  assert.equal(sup.length, 1); assert.equal(sup[0].suppressed, 'internal test harness only');
});

test('Python misuse rules', () => {
  assert.deepEqual(ids('bad.py'), ['ecb-mode:4', 'fast-hash-password:7', 'insecure-random:8', 'jwt-hardcoded-secret:10', 'jwt-signature-not-verified:9', 'static-iv:5', 'tls-verify-disabled:3', 'weak-pbkdf2:6'].sort());
});

test('Go misuse rules', () => {
  assert.deepEqual(ids('bad.go'), ['jwt-signature-not-verified:5', 'tls-verify-disabled:3', 'weak-pbkdf2:4']);
});

test('dependencies are evidence, capped at info except PQ libraries', () => {
  const d = Object.fromEntries(r.findings.filter((x) => x.kind === 'dependency').map((x) => [x.algorithm, x.tier]));
  assert.deepEqual(d, { 'jsonwebtoken': 'info', 'crypto-js': 'info', '@noble/post-quantum': 'pq-other', 'cryptography': 'info', 'pycrypto': 'info' });
});

test('readiness score and HTML report', async () => {
  const { readiness, toHtml } = await import('../src/html.js');
  assert.equal(readiness([]).score, 95);
  assert.equal(readiness([{ tier: 'pq-hybrid', context: 'code' }]).score, 100);
  assert.equal(readiness([{ tier: 'secret-exposure', context: 'test' }, { tier: 'pq-hybrid', context: 'code' }]).score, 100, 'test paths do not count');
  const low = readiness(Array(5).fill({ tier: 'secret-exposure', context: 'code' }));
  assert.equal(low.parts.secrets, -45); assert.equal(low.grade, 'D');
  const html = toHtml(r);
  assert.match(html, /<span class="score">\d+<\/span>/);
  assert.ok(!html.includes('super-secret') && !html.includes('BEGIN'), 'no secrets in HTML');
  assert.ok(!/<script[^>]+src=|<link[^>]+href=/.test(html), 'self-contained');
});

test('requirements.txt is not docs', async () => {
  const { pathContext } = await import('../src/context.js');
  assert.equal(pathContext('requirements.txt'), 'code'); assert.equal(pathContext('docs/notes.txt'), 'docs'); assert.equal(pathContext('NOTES.txt'), 'docs');
});
