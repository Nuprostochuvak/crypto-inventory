// crypto-inventory: ignore-file
// Live TLS check: the certificate chain a server sends (Chrome distrusts P-256 CA keys from
// 2027-03-15) and whether it negotiates hybrid post-quantum key exchange.
// Only public data is read: certificates and handshake parameters. Nothing is sent but a ClientHello.
import tls from 'node:tls';
import net from 'node:net';
import { X509Certificate } from 'node:crypto';
import { certFinding } from './detectors/keys.js';
import { curveTier, normalizeCurve, CHROME_P256_CA_DISTRUST } from './tiers.js';

/** "host", "host:port", "[v6]:port" or "https://host/path" -> { host, port }. */
export function parseTarget(t) {
  let s = String(t).trim().replace(/^[a-z]+:\/\//i, '').replace(/\/.*$/, '');
  let port = 443;
  const v6 = s.match(/^\[([^\]]+)\](?::(\d+))?$/);
  if (v6) return { host: v6[1], port: v6[2] ? +v6[2] : port };
  const m = s.match(/^([^:]+):(\d+)$/);
  if (m) { s = m[1]; port = +m[2]; }
  return { host: s, port };
}

export function handshake(host, port, { timeout, ca, groups }) {
  return new Promise((resolve, reject) => {
    const sock = tls.connect({
      host, port, servername: net.isIP(host) ? undefined : host, ca,
      rejectUnauthorized: false, // we report trust problems instead of failing on them
      ...(groups ? { ecdhCurve: groups } : {}),
    });
    const timer = setTimeout(() => { sock.destroy(); reject(new Error(`timeout after ${timeout} ms`)); }, timeout);
    sock.once('secureConnect', () => {
      clearTimeout(timer);
      const chain = [];
      let c = sock.getPeerCertificate(true);
      const seen = new Set();
      while (c && c.raw && !seen.has(c.fingerprint256)) {
        seen.add(c.fingerprint256);
        chain.push(new X509Certificate(c.raw));
        c = c.issuerCertificate;
      }
      const res = { chain, authorized: sock.authorized, authError: sock.authorizationError ? String(sock.authorizationError) : null, protocol: sock.getProtocol(), group: (sock.getEphemeralKeyInfo() || {}).name || null };
      sock.end();
      resolve(res);
    });
    sock.once('error', (e) => { clearTimeout(timer); reject(e); });
  });
}

export const HYBRID = 'X25519MLKEM768';

/** Findings for one live target. `ca` (PEM) adds trust anchors, for private PKI and tests. */
export async function checkHost(target, { timeout = 8000, ca } = {}) {
  const { host, port } = parseTarget(target);
  const where = `${host}:${port}`;
  const out = [];
  let r;
  try {
    r = await handshake(host, port, { timeout, ca });
  } catch (e) {
    return [{ file: where, line: 0, kind: 'tls-host', algorithm: 'connect', detail: 'failed', tier: 'info', note: String(e.message).slice(0, 160), context: 'live' }];
  }
  // Certificate chain, leaf first. A publicly trusted chain makes a P-256 root a real problem too.
  r.chain.forEach((cert, i) => {
    const f = certFinding(where, i + 1, cert);
    const pos = i === 0 ? 'leaf' : cert.subject === cert.issuer ? 'root' : 'intermediate';
    f.kind = 'tls-chain';
    if (cert.ca && f.detail === 'P-256' && pos === 'root' && r.authorized) {
      f.tier = 'legacy';
      f.note = `publicly trusted root CA key on P-256: Chrome stops trusting it on ${CHROME_P256_CA_DISTRUST}; ` + f.note.replace(/^root CA key on P-256:[^;]*; /, '');
    }
    if (!f.note.startsWith(pos)) f.note = `${pos}; ${f.note}`;
    f.context = 'live';
    out.push(f);
  });
  if (!r.authorized) out.push({ file: where, line: 0, kind: 'tls-host', algorithm: 'trust', detail: 'untrusted', tier: 'info', note: `chain not trusted by this machine: ${r.authError}`, context: 'live' });

  // Key exchange: what the server picked with this client's defaults, then a hybrid-only probe.
  const group = r.group ? normalizeCurve(r.group) : null;
  let pq = null;
  // The probe offers only the hybrid group, so a completed handshake proves the server supports it.
  // (Node reports no ephemeral key info for KEM groups, so the group name itself can't be read.)
  try {
    await handshake(host, port, { timeout, ca, groups: HYBRID });
    pq = true;
  } catch (e) {
    pq = /set ECDH curve|unsupported|unknown group|invalid.*curve/i.test(String(e.message)) ? null : false;
  }
  out.push({
    file: where, line: 0, kind: 'tls-handshake', algorithm: 'ecdh-groups',
    detail: `${r.protocol || '?'}${group ? `, ${group}` : ''}`,
    tier: pq ? 'pq-hybrid' : group ? curveTier(group) : pq === false ? 'watch-ecc' : 'info',
    note: pq ? `server accepts ${HYBRID}` : pq === false ? `server did not accept ${HYBRID} (hybrid post-quantum key exchange is off)` : `could not test ${HYBRID}: the local OpenSSL lacks it (needs 3.5+)`,
    context: 'live',
  });
  return out;
}
