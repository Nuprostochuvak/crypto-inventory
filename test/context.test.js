// crypto-inventory: ignore-file
import test from 'node:test';
import assert from 'node:assert/strict';
import { pathContext, compileGlobs } from '../src/context.js';

test('path contexts', () => {
  const cases = {
    'src/server/tls.go': 'code', 'server/tls_test.go': 'test', 'vectors/cryptography_vectors/x.pem': 'test',
    'benchmarks/keys/es-256-private.key': 'test', 'internal/suites/common/pki/private.pem': 'test',
    'vendor/github.com/aws/client.go': 'vendor', 'third_party/x/y.c': 'vendor', 'docs/x509/ocsp.rst': 'docs',
    'README.md': 'docs', 'examples/nginx/site.conf': 'example', 'src/auth.spec.ts': 'test', 'tests/test_jwt.py': 'test',
    'pkg/test_helpers.py': 'test', 'lib/latest.js': 'code', 'contest/x.js': 'code',
  };
  for (const [p, c] of Object.entries(cases)) assert.equal(pathContext(p), c, p);
});
test('extra test globs', () => {
  assert.equal(pathContext('server/configs/certs/k.pem', compileGlobs(['**/configs/certs/**'])), 'test');
});
