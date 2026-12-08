// crypto-inventory: ignore-file
// Container images and root filesystems: which TLS runtime they ship decides whether hybrid
// post-quantum key exchange is on by default, something a source scan cannot see.
//   - OpenSSL version of the OS (libcrypto): 3.5+ offers X25519MLKEM768 by default.
//   - Node: OpenSSL is statically linked into the node binary; its version decides.
//   - Go binaries: Go version + DefaultGODEBUG from the embedded build info.
//   - Python: uses the OS OpenSSL through _ssl.
// Input: `docker save` tar (also OCI layout tars), a rootfs tar(.gz), or an extracted directory.
// Layers are streamed; only small text candidates and runtime binaries are kept in memory.
import { createReadStream, openSync, readSync, closeSync, statSync, mkdtempSync, mkdirSync, writeFileSync, readdirSync, readFileSync, rmSync, lstatSync } from 'node:fs';
import { createGunzip } from 'node:zlib';
import { join, dirname, posix } from 'node:path';
import { tmpdir } from 'node:os';

const BLOCK = 512;
const MAX_BINARY = 300 * 1024 * 1024;

// ---------- tar ----------
function cstr(b, off, len) { const s = b.subarray(off, off + len); const z = s.indexOf(0); return s.subarray(0, z < 0 ? len : z).toString('utf8'); }
function octal(b, off, len) {
  if (b[off] & 0x80) { let n = 0; for (let i = off + 1; i < off + len; i++) n = n * 256 + b[i]; return n; } // base-256
  return parseInt(cstr(b, off, len).trim() || '0', 8);
}
function parsePax(buf) {
  const out = {}; let i = 0;
  while (i < buf.length) {
    const sp = buf.indexOf(0x20, i); if (sp < 0) break;
    const len = parseInt(buf.subarray(i, sp).toString(), 10); if (!len) break;
    const kv = buf.subarray(sp + 1, i + len - 1).toString('utf8'); const eq = kv.indexOf('=');
    out[kv.slice(0, eq)] = kv.slice(eq + 1); i += len;
  }
  return out;
}

/**
 * Streaming tar parser. onEntry({ name, type, size, linkname }) returns 'keep' to receive the
 * data via onData(entry, buffer), anything else to skip it. Handles GNU long names and pax.
 */
export async function walkTar(stream, onEntry, onData) {
  let buf = Buffer.alloc(0), state = 'header', entry = null, remaining = 0, pad = 0, chunks = [], keep = false;
  let longName = null, pax = null, zeros = 0;
  for await (const chunk of stream) {
    buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
    for (;;) {
      if (state === 'header') {
        if (buf.length < BLOCK) break;
        const h = buf.subarray(0, BLOCK); buf = buf.subarray(BLOCK);
        if (h.every((x) => x === 0)) { if (++zeros >= 2) return; continue; }
        zeros = 0;
        const typeflag = String.fromCharCode(h[156] || 48);
        const prefix = cstr(h, 345, 155);
        let name = (prefix ? prefix + '/' : '') + cstr(h, 0, 100);
        const size = octal(h, 124, 12);
        if (longName) { name = longName; longName = null; }
        if (pax && pax.path) name = pax.path;
        const realSize = pax && pax.size ? parseInt(pax.size, 10) : size;
        pax = typeflag === 'x' || typeflag === 'L' ? pax : null;
        entry = { name: name.replace(/^\.\//, ''), type: typeflag, size: realSize, linkname: cstr(h, 157, 100) };
        remaining = realSize; pad = (BLOCK - (realSize % BLOCK)) % BLOCK; chunks = [];
        keep = typeflag === 'L' || typeflag === 'x' || typeflag === 'g' ? true : onEntry(entry) === 'keep';
        state = 'data';
        if (remaining === 0) { state = 'pad'; if (keep && !'Lxg'.includes(typeflag)) await onData(entry, Buffer.alloc(0)); }
        continue;
      }
      if (state === 'data') {
        if (!buf.length) break;
        const take = Math.min(remaining, buf.length);
        if (keep) chunks.push(buf.subarray(0, take));
        buf = buf.subarray(take); remaining -= take;
        if (remaining > 0) break;
        if (keep) {
          const data = Buffer.concat(chunks); chunks = [];
          if (entry.type === 'L') longName = cstr(data, 0, data.length);
          else if (entry.type === 'x') pax = parsePax(data);
          else if (entry.type !== 'g') await onData(entry, data);
        }
        state = 'pad';
      }
      if (state === 'pad') {
        if (buf.length < pad) { pad -= buf.length; buf = Buffer.alloc(0); break; }
        buf = buf.subarray(pad); pad = 0; state = 'header';
      }
    }
  }
}

/** Index of an uncompressed outer tar: name -> { offset, size } (seeks over data). */
function indexTar(file) {
  const fd = openSync(file, 'r'); const h = Buffer.alloc(BLOCK); const idx = {}; let pos = 0, longName = null;
  try {
    for (;;) {
      if (readSync(fd, h, 0, BLOCK, pos) < BLOCK || h.every((x) => x === 0)) break;
      const type = String.fromCharCode(h[156] || 48); const size = octal(h, 124, 12);
      let name = (cstr(h, 345, 155) ? cstr(h, 345, 155) + '/' : '') + cstr(h, 0, 100);
      if (longName) { name = longName; longName = null; }
      if (type === 'L') { const b = Buffer.alloc(size); readSync(fd, b, 0, size, pos + BLOCK); longName = cstr(b, 0, size); }
      else idx[name.replace(/^\.\//, '')] = { offset: pos + BLOCK, size, type };
      pos += BLOCK + Math.ceil(size / BLOCK) * BLOCK;
    }
  } finally { closeSync(fd); }
  return idx;
}
const readRange = (file, { offset, size }) => { const fd = openSync(file, 'r'); const b = Buffer.alloc(size); readSync(fd, b, 0, size, offset); closeSync(fd); return b; };

/** Read stream for [offset, offset+size) of a file, gunzipped if it starts with the gzip magic. */
function openRange(file, offset = 0, size = statSync(file).size - offset) {
  const fd = openSync(file, 'r'); const m = Buffer.alloc(2); readSync(fd, m, 0, 2, offset); closeSync(fd);
  const raw = createReadStream(file, { start: offset, end: offset + size - 1 });
  return m[0] === 0x1f && m[1] === 0x8b ? raw.pipe(createGunzip()) : raw;
}

// ---------- runtime detection ----------
const OPENSSL_RE = /OpenSSL (\d+)\.(\d+)\.(\d+)([a-z]?)(?:[+-][\w.]+)?\s+\d{1,2} [A-Z][a-z]{2} \d{4}/;
const NODE_RE = /node-v(\d+\.\d+\.\d+)-headers/;
const GO_MAGIC = Buffer.from('\xff Go buildinf:', 'latin1');

function readVarint(b, off) { let x = 0, s = 0, i = off; for (;;) { const c = b[i++]; x += (c & 0x7f) * 2 ** s; if (c < 0x80) return [x, i]; s += 7; } }

/** Go build info from a binary: { go: 'go1.24.2', path, defaultGodebug } or null. Go 1.18+ layout. */
export function goBuildInfo(bin) {
  const i = bin.indexOf(GO_MAGIC);
  if (i < 0 || i + 32 > bin.length) return null;
  const flags = bin[i + 15];
  if (!(flags & 2)) return null; // pre-1.18 pointer layout: not decoded
  let [len, off] = readVarint(bin, i + 32);
  const go = bin.subarray(off, off + len).toString('utf8'); off += len;
  [len, off] = readVarint(bin, off);
  const mod = bin.subarray(off, off + len).toString('utf8');
  const path = (mod.match(/(?:^|\n|[^\n]*?)path\t([^\n]+)/) || [])[1] || null; // modinfo starts with a 16-byte sentinel
  const defaultGodebug = (mod.match(/^build\tDefaultGODEBUG=(.*)$/m) || [])[1] || '';
  return /^go1\.\d+/.test(go) ? { go, path, defaultGodebug } : null;
}

export function opensslTier(major, minor) {
  if (major < 3) return 'legacy'; // 1.1.1 is end of life
  if (major > 3 || minor >= 5) return 'pq-hybrid';
  return 'watch-ecc';
}

function goTier(info) {
  const m = String(info.version || info.go).match(/^go1\.(\d+)/); const minor = m ? +m[1] : 0;
  if (/tlsmlkem=0/.test(info.defaultGodebug) || minor < 24) return 'watch-ecc';
  return 'pq-hybrid';
}

/** Classify one binary by path + content. Returns a runtime record or null. */
export function inspectBinary(path, data) {
  const base = posix.basename(path);
  if (/^libcrypto\.so\.\d/.test(base) || /^libcrypto-\d.*\.so/.test(base)) {
    const m = data.toString('latin1').match(OPENSSL_RE);
    if (m) return { kind: 'openssl', path, version: `${m[1]}.${m[2]}.${m[3]}${m[4]}`, major: +m[1], minor: +m[2] };
  }
  if (base === 'node' || base === 'nodejs') {
    const s = data.toString('latin1');
    const n = s.match(NODE_RE); const o = s.match(OPENSSL_RE);
    if (n) return { kind: 'node', path, version: n[1], openssl: o ? `${o[1]}.${o[2]}.${o[3]}${o[4]}` : null, major: o ? +o[1] : null, minor: o ? +o[2] : null };
  }
  if (data[0] === 0x7f && data[1] === 0x45) { // ELF
    const g = goBuildInfo(data);
    if (g) return { kind: 'go', path, version: g.go, module: g.path, defaultGodebug: g.defaultGodebug };
  }
  return null;
}

export function runtimeFindings(where, runtimes, osRelease) {
  const out = [];
  const os = osRelease ? (osRelease.match(/^PRETTY_NAME="?([^"\n]+)/m) || [])[1] : null;
  for (const r of runtimes) {
    const file = `${where}:/${r.path}`;
    if (r.kind === 'openssl') {
      out.push({ file, line: 0, kind: 'runtime', algorithm: 'openssl', detail: `OpenSSL ${r.version}`, tier: opensslTier(r.major, r.minor),
        note: `${os ? os + '; ' : ''}system OpenSSL used by nginx, Apache, HAProxy, Python, Ruby, PHP: ${r.major === 3 && r.minor >= 5 ? 'offers X25519MLKEM768 by default' : r.major < 3 ? 'end of life, no post-quantum groups' : 'no ML-KEM groups (needs 3.5+ or the oqs-provider)'}`, context: 'code' });
    } else if (r.kind === 'node') {
      out.push({ file, line: 0, kind: 'runtime', algorithm: 'node', detail: `Node ${r.version}, OpenSSL ${r.openssl || '?'}`, tier: r.major == null ? 'info' : opensslTier(r.major, r.minor),
        note: `Node links its own OpenSSL: ${r.major == null ? 'version not found' : r.major === 3 && r.minor >= 5 ? 'X25519MLKEM768 offered by default' : 'no hybrid post-quantum key exchange by default'}`, context: 'code' });
    } else if (r.kind === 'go') {
      const t = goTier(r);
      out.push({ file, line: 0, kind: 'runtime', algorithm: 'go-binary', detail: `${r.version}${r.module ? ' ' + r.module : ''}`, tier: t,
        note: t === 'pq-hybrid' ? 'crypto/tls offers X25519MLKEM768 by default (unless CurvePreferences is set in code)' : /tlsmlkem=0/.test(r.defaultGodebug) ? 'built with DefaultGODEBUG tlsmlkem=0: hybrid post-quantum key exchange turned off' : 'built with Go < 1.24 defaults: no X25519MLKEM768', context: 'code' });
    }
  }
  return out;
}

// ---------- image / rootfs ----------
const TEXT_CANDIDATE = /\.(pem|crt|cer|key|der|p12|pfx|conf|cnf|cfg|ya?ml|toml|json|ini|env|go|py|m?[jt]s|cjs|properties|xml)$|(^|\/)(sshd?_config|Caddyfile|nginx\.conf|go\.mod|\.env)$/;
const SKIP_DIR = /^(proc|sys|dev|run|tmp|var\/cache|var\/lib\/apt|var\/lib\/dpkg|usr\/share\/(doc|man|info|locale|zoneinfo|i18n)|usr\/include)\//;
const BINARY_CANDIDATE = (p, size) => size <= MAX_BINARY && (/(^|\/)lib[^/]*\/(.*\/)?libcrypto[.-]/.test(p) || /(^|\/)(node|nodejs)$/.test(p) || /(^|\/)(s?bin|usr\/(local\/)?s?bin|app|srv|opt\/[^/]+(\/bin)?|ko-app)\/[^/]+$/.test(p) || /^[^/]+$/.test(p));

function applyWhiteout(map, path) {
  const dir = posix.dirname(path); const base = posix.basename(path);
  if (base === '.wh..wh..opq') { for (const k of map.keys()) if (k.startsWith(dir + '/')) map.delete(k); return true; }
  if (base.startsWith('.wh.')) { const t = posix.join(dir, base.slice(4)); for (const k of map.keys()) if (k === t || k.startsWith(t + '/')) map.delete(k); return true; }
  return false;
}

async function collectFromStreams(layers, maxSize) {
  const texts = new Map(); const runtimes = new Map(); let osRelease = null;
  for (const open of layers) {
    await walkTar(open(), (e) => {
      const p = e.name.replace(/^\/+/, '');
      if (applyWhiteout(texts, p) | applyWhiteout(runtimes, p)) return 'skip';
      if (e.type !== '0' && e.type !== '\0' && e.type !== '7') return 'skip';
      if (SKIP_DIR.test(p)) return 'skip';
      if (p === 'etc/os-release' || p === 'usr/lib/os-release') return 'keep';
      if (TEXT_CANDIDATE.test(p) && e.size <= maxSize) return 'keep';
      if (BINARY_CANDIDATE(p, e.size)) return 'keep';
      return 'skip';
    }, async (e, data) => {
      const p = e.name.replace(/^\/+/, '');
      if (p.endsWith('os-release')) { osRelease = data.toString('utf8'); return; }
      const rt = data.length > 4096 ? inspectBinary(p, data) : null;
      if (rt) { runtimes.set(p, rt); return; }
      if (TEXT_CANDIDATE.test(p) && data.length <= maxSize) texts.set(p, data);
    });
  }
  return { texts, runtimes: [...runtimes.values()], osRelease };
}

function collectFromDir(root, maxSize) {
  const texts = new Map(); const runtimes = [];
  let osRelease = null;
  try { osRelease = readFileSync(join(root, 'etc/os-release'), 'utf8'); } catch { /* none */ }
  const walk = (rel) => {
    let ents; try { ents = readdirSync(join(root, rel), { withFileTypes: true }); } catch { return; }
    for (const d of ents) {
      const p = rel ? `${rel}/${d.name}` : d.name;
      if (d.isDirectory()) { if (!SKIP_DIR.test(p + '/')) walk(p); continue; }
      if (!d.isFile()) continue;
      let size; try { size = lstatSync(join(root, p)).size; } catch { continue; }
      if (BINARY_CANDIDATE(p, size) && size > 4096) { const rt = inspectBinary(p, readFileSync(join(root, p))); if (rt) { runtimes.push(rt); continue; } }
    }
  };
  walk('');
  return { texts, runtimes, osRelease, dir: root };
}

/** Layer openers for a docker-save / OCI-layout tar, or null if it is a plain rootfs tar. */
function imageLayers(file) {
  let idx;
  try { idx = indexTar(file); } catch { return null; }
  const manifest = idx['manifest.json'];
  if (manifest) {
    const m = JSON.parse(readRange(file, manifest).toString('utf8'));
    const layers = (Array.isArray(m) ? m[0] : m).Layers || [];
    return layers.map((l) => { const e = idx[l.replace(/^\.\//, '')]; if (!e) throw new Error(`layer ${l} missing in ${file}`); return () => openRange(file, e.offset, e.size); });
  }
  if (idx['index.json'] && idx['oci-layout']) {
    const index = JSON.parse(readRange(file, idx['index.json']).toString('utf8'));
    const blob = (d) => idx[`blobs/${d.replace(':', '/')}`];
    const man = JSON.parse(readRange(file, blob(index.manifests[0].digest)).toString('utf8'));
    const m2 = man.layers ? man : JSON.parse(readRange(file, blob(man.manifests[0].digest)).toString('utf8'));
    return m2.layers.map((l) => { const e = blob(l.digest); return () => openRange(file, e.offset, e.size); });
  }
  return null;
}

/**
 * Scan an image. Returns { runtimeFindings, dir, cleanup } where dir holds extracted text
 * candidates (scan it with scan()). For a directory input, dir is the directory itself.
 */
export async function loadImage(input, { maxSize = 2 * 1024 * 1024 } = {}) {
  const where = `image:${posix.basename(input)}`;
  if (statSync(input).isDirectory()) {
    const r = collectFromDir(input, maxSize);
    return { where, dir: input, runtimes: r.runtimes, findings: runtimeFindings(where, r.runtimes, r.osRelease), cleanup: () => {} };
  }
  const layers = (/\.(tar\.gz|tgz)$/.test(input) ? null : imageLayers(input)) || [() => openRange(input)];
  const r = await collectFromStreams(layers, maxSize);
  const dir = mkdtempSync(join(tmpdir(), 'ci-image-'));
  for (const [p, data] of r.texts) { const f = join(dir, p); mkdirSync(dirname(f), { recursive: true }); writeFileSync(f, data); }
  return { where, dir, runtimes: r.runtimes, findings: runtimeFindings(where, r.runtimes, r.osRelease), cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}
