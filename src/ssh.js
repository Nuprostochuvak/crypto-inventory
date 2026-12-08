// crypto-inventory: ignore-file
// Live SSH check: reads the server's KEXINIT (sent before any authentication) and reports the
// key exchange and host key algorithms it offers, including hybrid post-quantum kex.
// Nothing is authenticated and no credentials are used: the connection closes after KEXINIT.
import net from 'node:net';
import { sshAlgTier } from './detectors/sshconfig.js';
import { worst } from './tiers.js';
import { parseTarget } from './host.js';

const PQ_KEX = /^(mlkem768x25519-sha256|sntrup761x25519-sha512(@openssh\.com)?|mlkem\d+nistp\d+-sha\d+)$/;

/** Parse an SSH_MSG_KEXINIT payload (starting at the message byte). */
export function parseKexinit(payload) {
  if (payload[0] !== 20) throw new Error(`not KEXINIT (msg ${payload[0]})`);
  let off = 17; // msg byte + 16-byte cookie
  const names = [];
  for (let i = 0; i < 10; i++) {
    const len = payload.readUInt32BE(off); off += 4;
    names.push(payload.subarray(off, off + len).toString('ascii').split(',').filter(Boolean)); off += len;
  }
  const [kex, hostKey, encC2S, encS2C, macC2S, macS2C] = names;
  return { kex, hostKey, enc: [...new Set([...encC2S, ...encS2C])], mac: [...new Set([...macC2S, ...macS2C])] };
}

/** Connect, exchange banners, read the server KEXINIT. Resolves { banner, kexinit }. */
export function readKexinit(host, port = 22, { timeout = 8000 } = {}) {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host, port });
    let buf = Buffer.alloc(0), banner = null;
    const done = (err, val) => { clearTimeout(timer); sock.destroy(); err ? reject(err) : resolve(val); };
    const timer = setTimeout(() => done(new Error(`timeout after ${timeout} ms`)), timeout);
    sock.on('error', (e) => done(e));
    sock.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (!banner) {
        const nl = buf.indexOf('\n');
        if (nl < 0) { if (buf.length > 8192) done(new Error('no SSH banner')); return; }
        const line = buf.subarray(0, nl).toString('utf8').replace(/\r$/, '');
        buf = buf.subarray(nl + 1);
        if (line.startsWith('SSH-')) { banner = line; sock.write('SSH-2.0-crypto-inventory\r\n'); }
      }
      if (buf.length < 5) return;
      const len = buf.readUInt32BE(0);
      if (len > 256 * 1024) return done(new Error('oversized SSH packet'));
      if (buf.length < 4 + len) return;
      const pad = buf[4];
      try { done(null, { banner, kexinit: parseKexinit(buf.subarray(5, 4 + len - pad)) }); } catch (e) { done(e); }
    });
  });
}

export async function checkSsh(target, { timeout } = {}) {
  const t = parseTarget(target);
  const port = /:\d+$/.test(String(target).replace(/^\[.*\]/, '')) ? t.port : 22;
  const where = `ssh://${t.host}:${port}`;
  let r;
  try { r = await readKexinit(t.host, port, { timeout }); }
  catch (e) { return [{ file: where, line: 0, kind: 'ssh-host', algorithm: 'connect', detail: 'failed', tier: 'info', note: String(e.message).slice(0, 160), context: 'live' }]; }
  const kex = r.kexinit.kex.filter((a) => !/^ext-info|^kex-strict/.test(a));
  const pq = kex.filter((a) => PQ_KEX.test(a));
  const legacy = [...kex, ...r.kexinit.hostKey].filter((a) => sshAlgTier(a) === 'legacy');
  const out = [{
    file: where, line: 0, kind: 'ssh-kex', algorithm: 'kexalgorithms', detail: kex.join(','),
    tier: pq.length ? 'pq-hybrid' : worst(kex.map(sshAlgTier)),
    note: `${r.banner}; ${pq.length ? `offers hybrid post-quantum kex: ${pq.join(', ')}` : 'no hybrid post-quantum kex offered (OpenSSH 9.0+ has sntrup761x25519, 9.9+ mlkem768x25519)'}`,
    context: 'live',
  }, {
    file: where, line: 0, kind: 'ssh-hostkey', algorithm: 'hostkeyalgorithms', detail: r.kexinit.hostKey.join(','),
    tier: worst(r.kexinit.hostKey.map(sshAlgTier)), note: 'host key algorithms the server offers', context: 'live',
  }];
  if (legacy.length) out.push({ file: where, line: 0, kind: 'ssh-kex', algorithm: 'legacy', detail: legacy.join(','), tier: 'legacy', note: 'server still offers SHA-1 or DSA based algorithms', context: 'live' });
  return out;
}
