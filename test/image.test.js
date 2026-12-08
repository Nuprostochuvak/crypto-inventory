// crypto-inventory: ignore-file
// --image: a synthetic `docker save` tar with two layers (one gzipped, one with a whiteout).
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { gzipSync } from 'node:zlib';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { goBuildInfo, inspectBinary, opensslTier, loadImage } from '../src/image.js';

const CLI = new URL('../bin/crypto-inventory.js', import.meta.url).pathname;

function tar(files) {
  const blocks = [];
  for (const [name, content] of Object.entries(files)) {
    const data = Buffer.isBuffer(content) ? content : Buffer.from(content);
    const h = Buffer.alloc(512);
    h.write(name, 0, 100); h.write('0000644\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116);
    h.write(data.length.toString(8).padStart(11, '0') + '\0', 124); h.write('00000000000\0', 136);
    h.write('        ', 148); h.write('0', 156); h.write('ustar\0', 257); h.write('00', 263);
    let sum = 0; for (const b of h) sum += b; h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
    blocks.push(h, data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return Buffer.concat(blocks);
}
const pad = (s) => Buffer.concat([Buffer.alloc(5000, 1), Buffer.from(s), Buffer.alloc(5000, 2)]);

function fakeGo(goVersion, godebug) {
  const mod = `0w\xaf\x0c\x92t\x08\x02A\xe1\xc1\x07\xe6\xd6\x18\xe6path\texample.com/api\nbuild\tDefaultGODEBUG=${godebug}\n`;
  const varint = (n) => { const b = []; while (n >= 0x80) { b.push((n & 0x7f) | 0x80); n >>= 7; } b.push(n); return Buffer.from(b); };
  const hdr = Buffer.alloc(32); Buffer.from('\xff Go buildinf:', 'latin1').copy(hdr); hdr[14] = 8; hdr[15] = 2;
  const m = Buffer.from(mod, 'latin1');
  return Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(5000), hdr, varint(goVersion.length), Buffer.from(goVersion), varint(m.length), m, Buffer.alloc(100)]);
}

test('goBuildInfo + inspectBinary', () => {
  assert.equal(goBuildInfo(fakeGo('go1.25.1', '')).go, 'go1.25.1');
  assert.equal(goBuildInfo(fakeGo('go1.24.7', 'tlsmlkem=0')).defaultGodebug, 'tlsmlkem=0');
  assert.equal(goBuildInfo(fakeGo('go1.25.1', '')).path, 'example.com/api');
  assert.equal(inspectBinary('usr/lib/x86_64-linux-gnu/libcrypto.so.3', pad('OpenSSL 3.0.13 30 Jan 2024')).version, '3.0.13');
  const n = inspectBinary('usr/local/bin/node', pad('xx node-v24.1.0-headers.tar.gz yy OpenSSL 3.5.2+quic 5 Aug 2025 zz'));
  assert.equal(n.version, '24.1.0'); assert.equal(n.openssl, '3.5.2');
  assert.equal(opensslTier(3, 5), 'pq-hybrid'); assert.equal(opensslTier(3, 0), 'watch-ecc'); assert.equal(opensslTier(1, 1), 'legacy');
});

test('--image: docker save tar, layered, gzip, whiteout', async () => {
  const d = mkdtempSync(join(tmpdir(), 'ci-img-'));
  try {
    const key = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' });
    const l1 = tar({
      'etc/os-release': 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n',
      'usr/lib/x86_64-linux-gnu/libcrypto.so.3': pad('OpenSSL 3.0.13 30 Jan 2024'),
      'usr/local/bin/node': pad('node-v22.11.0-headers OpenSSL 3.0.15+quic 3 Sep 2024'),
      'app/api': fakeGo('go1.25.1', ''),
      'app/legacy-api': fakeGo('go1.24.7', 'tlsmlkem=0,x509keypairleaf=0'),
      'app/old.pem': key,
      'etc/nginx/nginx.conf': 'http {\n  server {\n    listen 443 ssl;\n    ssl_ecdh_curve X25519:prime256v1;\n  }\n}\n',
    });
    const l2 = gzipSync(tar({ 'app/.wh.old.pem': '', 'app/new.pem': key }));
    const manifest = JSON.stringify([{ Config: 'cfg.json', RepoTags: ['demo:1'], Layers: ['l1/layer.tar', 'l2/layer.tar'] }]);
    const img = join(d, 'demo.tar');
    writeFileSync(img, tar({ 'manifest.json': manifest, 'cfg.json': '{}', 'l1/layer.tar': l1, 'l2/layer.tar': l2 }));

    const im = await loadImage(img);
    try {
      const rt = Object.fromEntries(im.findings.map((f) => [f.algorithm + ':' + f.file.split(':/')[1], f]));
      assert.equal(rt['openssl:usr/lib/x86_64-linux-gnu/libcrypto.so.3'].tier, 'watch-ecc');
      assert.match(rt['openssl:usr/lib/x86_64-linux-gnu/libcrypto.so.3'].note, /Debian GNU\/Linux 12/);
      assert.equal(rt['node:usr/local/bin/node'].detail, 'Node 22.11.0, OpenSSL 3.0.15');
      assert.equal(rt['go-binary:app/api'].tier, 'pq-hybrid');
      assert.equal(rt['go-binary:app/legacy-api'].tier, 'watch-ecc');
    } finally { im.cleanup(); }

    const r = spawnSync(process.execPath, [CLI, '--image', img, '--json'], { encoding: 'utf8' });
    const j = JSON.parse(r.stdout);
    const files = j.findings.map((f) => f.file);
    assert.ok(files.includes('image:demo.tar:/app/new.pem'), 'key from layer 2');
    assert.ok(!files.includes('image:demo.tar:/app/old.pem'), 'whiteout removes old.pem');
    assert.ok(files.includes('image:demo.tar:/etc/nginx/nginx.conf'));
    assert.ok(j.findings.some((f) => f.kind === 'runtime' && f.algorithm === 'go-binary'));
    assert.ok(!r.stdout.includes('BEGIN'), 'no key material in output');
  } finally { rmSync(d, { recursive: true, force: true }); }
});

test('--image: extracted directory', async () => {
  const d = mkdtempSync(join(tmpdir(), 'ci-root-'));
  try {
    const { mkdirSync } = await import('node:fs');
    mkdirSync(join(d, 'usr/lib'), { recursive: true }); mkdirSync(join(d, 'app'), { recursive: true });
    writeFileSync(join(d, 'usr/lib/libcrypto.so.3'), pad('OpenSSL 3.5.4 30 Sep 2025'));
    writeFileSync(join(d, 'app/api'), fakeGo('go1.25.1', ''));
    const im = await loadImage(d);
    assert.equal(im.findings.find((f) => f.algorithm === 'openssl').tier, 'pq-hybrid');
    assert.equal(im.findings.find((f) => f.algorithm === 'go-binary').tier, 'pq-hybrid');
  } finally { rmSync(d, { recursive: true, force: true }); }
});
