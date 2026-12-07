// crypto-inventory: ignore-file
// OpenSSH server/client config: KexAlgorithms, HostKeyAlgorithms, PubkeyAcceptedAlgorithms, HostKey.
import { basename } from 'node:path';
import { isPQ, pqTier, worst } from '../tiers.js';

const SSH_CONF = /^(sshd?_config|ssh_config)(\.\w+)?$/;
const PQ_KEX = ['mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com'];

/** Tier for a single SSH algorithm name (kex, host key or signature). */
export function sshAlgTier(a) {
  if (isPQ(a)) return pqTier(a);
  if (/^ssh-dss|group1-sha1|group14-sha1|group-exchange-sha1|^ssh-rsa$/.test(a)) return 'legacy'; // ssh-rsa = SHA-1 signatures
  if (/nistp384|nistp521/.test(a)) return 'ok-for-now';
  if (/curve25519|ed25519|ed448|nistp256|ecdh|ecdsa/.test(a)) return 'watch-ecc';
  if (/rsa|diffie-hellman/.test(a)) return 'ok-for-now';
  return 'info';
}

export function isSshConfig(file) {
  return SSH_CONF.test(basename(file)) || /\/ssh(d_config\.d|_config\.d)\/[^/]+\.conf$/.test(file);
}

export function detectSshConfig(file, text) {
  if (!isSshConfig(file)) return [];
  const out = [];
  const isServer = /sshd/.test(file);
  let sawKex = false;
  text.split('\n').forEach((raw, i) => {
    const m = raw.replace(/#.*$/, '').match(/^\s*(\w+)\s*=?\s*(.+?)\s*$/);
    if (!m) return;
    const [, key, val] = m;
    const k = key.toLowerCase();
    const line = i + 1;
    if (k === 'hostkey') {
      const tier = /dsa_key/.test(val) && !/ecdsa/.test(val) ? 'legacy' : /ecdsa|ed25519/.test(val) ? 'watch-ecc' : /rsa/.test(val) ? 'ok-for-now' : 'info';
      out.push({ file, line, kind: 'ssh-config', algorithm: 'host-key-file', detail: val, tier, note: 'host key file referenced (algorithm inferred from file name)' });
      return;
    }
    if (!['kexalgorithms', 'hostkeyalgorithms', 'pubkeyacceptedalgorithms', 'pubkeyacceptedkeytypes', 'casignaturealgorithms'].includes(k)) return;
    const algs = val.split(',').map((a) => a.trim().replace(/^[+\-^]/, '')).filter(Boolean);
    const removing = /^-/.test(val.trim());
    if (k === 'kexalgorithms') {
      sawKex = true;
      const pq = algs.filter(isPQ);
      const tier = removing ? 'info' : pq.length ? 'pq-hybrid' : worst(algs.map(sshAlgTier));
      const note = removing ? 'removes algorithms from defaults' : pq.length ? `hybrid PQ kex present (${pq.join(', ')})` : `no hybrid PQ kex: add ${PQ_KEX[0]} (OpenSSH >= 9.9) or ${PQ_KEX[1]} (>= 9.0)`;
      out.push({ file, line, kind: 'ssh-config', algorithm: 'KexAlgorithms', detail: algs.join(','), tier, note });
    } else {
      out.push({ file, line, kind: 'ssh-config', algorithm: key, detail: algs.join(','), tier: removing ? 'info' : worst(algs.map(sshAlgTier)), note: 'host/user key algorithms accepted' });
    }
  });
  if (isServer && !sawKex) {
    out.push({ file, line: 0, kind: 'ssh-config', algorithm: 'KexAlgorithms', detail: 'default', tier: 'info', note: 'KexAlgorithms not set: defaults depend on OpenSSH version (>= 9.0 offers sntrup761x25519, >= 9.9 mlkem768x25519). Check `sshd -V`.' });
  }
  return out;
}
