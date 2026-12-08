// crypto-inventory: ignore-file
// LLM triage and fixes against a mock Messages API: redaction, self-check, gating, validation.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn, spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdtempSync, rmSync, cpSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { redact, unifiedDiff, deterministicFix } from '../src/llm.js';

const CLI = new URL('../bin/crypto-inventory.js', import.meta.url).pathname;
const FIX = new URL('./fix-fixtures/', import.meta.url).pathname;

function mockApi(answer) {
  const bodies = [];
  const srv = http.createServer((req, res) => {
    let b = ''; req.on('data', (c) => (b += c)); req.on('end', () => {
      const body = JSON.parse(b); bodies.push(body);
      const text = answer(body);
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ content: [{ type: 'text', text: typeof text === 'string' ? text : JSON.stringify(text) }] }));
    });
  });
  return new Promise((r) => srv.listen(0, '127.0.0.1', () => r({ srv, bodies, url: `http://127.0.0.1:${srv.address().port}` })));
}
function run(args, env) {
  return new Promise((resolve) => {
    const p = spawn(process.execPath, [CLI, ...args], { env: { ...process.env, ...env } });
    let out = '', err = ''; p.stdout.on('data', (d) => (out += d)); p.stderr.on('data', (d) => (err += d));
    p.on('close', (code) => resolve({ code, out, err }));
  });
}

test('redact removes key material and secret literals', () => {
  const r = redact(readFileSync(FIX + 'auth.js', 'utf8'));
  assert.ok(!r.includes('MFkwEwYH')); assert.ok(!r.includes('super-secret-value'));
  assert.match(r, /<redacted key material>/); assert.match(r, /jwt\.verify\(token, KEY\)/);
});

test('unifiedDiff + deterministic Go fix', () => {
  const t = readFileSync(FIX + 'srv.go', 'utf8');
  const f = { line: 6, tier: 'watch-ecc', note: 'go tls.Config CurvePreferences; x' };
  const fix = deterministicFix(t, f);
  assert.match(fix.replacement, /\{tls\.X25519MLKEM768, tls\.X25519, tls\.CurveP256\}/);
  const d = unifiedDiff('srv.go', t, fix.start, fix.end, fix.replacement);
  assert.match(d, /^--- a\/srv\.go\n\+\+\+ b\/srv\.go\n@@ -3,5 \+3,5 @@/);
  const dir = mkdtempSync(join(tmpdir(), 'ci-diff-'));
  try {
    writeFileSync(join(dir, 'srv.go'), t); writeFileSync(join(dir, 'p.diff'), d);
    const g = spawnSync('git', ['apply', '--check', 'p.diff'], { cwd: dir, encoding: 'utf8' });
    assert.equal(g.status, 0, g.stderr);
  } finally { rmSync(dir, { recursive: true, force: true }); }
  assert.match(d, /\n-\tCurvePreferences: \[\]tls\.CurveID\{tls\.X25519, tls\.CurveP256\},\n\+\tCurvePreferences: \[\]tls\.CurveID\{tls\.X25519MLKEM768, /);
});

test('--triage: fixed questions + self-check, redacted, false-positive no longer fails the build', async () => {
  const api = await mockApi((body) => {
    const last = body.messages[body.messages.length - 1].content;
    const isSecret = /jwt-hardcoded-secret/.test(body.messages[0].content);
    if (/Re-check/.test(last)) return { verdict: isSecret ? 'false-positive' : 'confirmed', reason: isSecret ? 'demo value in example module' : 'verify without algorithms in prod path', fix: 'pin algorithms' };
    return { verdict: 'confirmed', reason: 'first pass', fix: '' };
  });
  try {
    const r = await run([FIX, '--json', '--triage'], { ANTHROPIC_API_KEY: 'test', ANTHROPIC_BASE_URL: api.url });
    const j = JSON.parse(r.out);
    const tri = j.findings.filter((f) => f.triage);
    assert.ok(tri.length >= 2, r.err);
    assert.equal(tri.find((f) => f.algorithm === 'jwt-hardcoded-secret').triage.verdict, 'false-positive');
    assert.equal(tri.find((f) => f.algorithm === 'jwt-verify-no-algorithms').triage.verdict, 'confirmed');
    assert.equal(api.bodies.length, tri.length * 2, 'two passes per finding');
    const sent = JSON.stringify(api.bodies);
    assert.ok(!sent.includes('super-secret-value') && !sent.includes('MFkwEwYH'), 'nothing secret sent to the model');
    assert.match(api.bodies[0].messages[0].content, /1\. context: .*\n2\. real/);
    assert.equal(r.code, 2, 'the confirmed legacy finding still fails the build');
  } finally { api.srv.close(); }
});

test('--fix-out: rule-based + model fix, each validated by re-scanning; bad fixes dropped', async () => {
  const api = await mockApi((body) => {
    const c = body.messages[0].content;
    if (/jwt-verify-no-algorithms/.test(c)) return { start: 6, end: 6, replacement: "  return jwt.verify(token, KEY, { algorithms: ['ES256'] });", explanation: 'pin ES256' };
    return { start: 1, end: 1, replacement: "const jwt = require('jsonwebtoken');", explanation: 'no-op that must be rejected' };
  });
  const d = mkdtempSync(join(tmpdir(), 'ci-fix-'));
  try {
    const out = join(d, 'fixes.patch');
    const r = await run([FIX, '--fix-out', out, '--no-color'], { ANTHROPIC_API_KEY: 'test', ANTHROPIC_BASE_URL: api.url });
    const patch = readFileSync(out, 'utf8');
    assert.match(r.err, /2 validated fixes/);
    assert.match(patch, /\+\s+return jwt\.verify\(token, KEY, \{ algorithms: \['ES256'\] \}\);/);
    assert.match(patch, /X25519MLKEM768/);
    assert.ok(!/no-op that must be rejected/.test(patch));
    cpSync(FIX, join(d, 'src'), { recursive: true });
    const g = spawnSync('git', ['apply', out], { cwd: join(d, 'src'), encoding: 'utf8' });
    assert.equal(g.status, 0, g.stderr);
    const after = await run([join(d, 'src'), '--json'], {});
    const left = JSON.parse(after.out).findings.map((f) => f.algorithm);
    assert.ok(!left.includes('jwt-verify-no-algorithms'), 'applied patch removes the finding');
  } finally { api.srv.close(); rmSync(d, { recursive: true, force: true }); }
});

test('--triage without a key is a usage error', async () => {
  const r = await run([FIX, '--triage'], { ANTHROPIC_API_KEY: '' });
  assert.equal(r.code, 1); assert.match(r.err, /ANTHROPIC_API_KEY/);
});
