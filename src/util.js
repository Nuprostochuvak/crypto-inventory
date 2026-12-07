// crypto-inventory: ignore-file
// Small helpers: line numbers, fingerprints, a minimal DER reader and SSH wire-format reader.
import { createHash } from 'node:crypto';

/** 1-based line number of a character offset. */
export function lineAt(text, index) {
  let n = 1;
  for (let i = 0; i < index; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
}

/** OpenSSH-style SHA256 fingerprint of a blob (public data only). */
export const sshFingerprint = (buf) => 'SHA256:' + createHash('sha256').update(buf).digest('base64').replace(/=+$/, '');
export const sha256Hex = (buf) => createHash('sha256').update(buf).digest('hex');

/** Fingerprint of a KeyObject's public half (SPKI DER). Never touches private bytes. */
export const keyFingerprint = (publicKey) =>
  'SHA256:' + createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('base64').replace(/=+$/, '');

// ---- minimal DER reader (enough to pull the signature algorithm OID out of a cert) ----
function readTLV(buf, pos) {
  const tag = buf[pos];
  let len = buf[pos + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[pos + 2 + i];
    hdr += n;
  }
  return { tag, start: pos + hdr, end: pos + hdr + len };
}

function decodeOID(bytes) {
  const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40];
  let v = 0;
  for (let i = 1; i < bytes.length; i++) {
    v = v * 128 + (bytes[i] & 0x7f);
    if (!(bytes[i] & 0x80)) { parts.push(v); v = 0; }
  }
  return parts.join('.');
}

const SIG_OIDS = {
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption', '1.2.840.113549.1.1.4': 'md5WithRSAEncryption',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption', '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption', '1.2.840.113549.1.1.10': 'rsassaPss',
  '1.2.840.10045.4.1': 'ecdsa-with-SHA1', '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384', '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448', '1.2.840.10040.4.3': 'dsa-with-SHA1',
  '2.16.840.1.101.3.4.3.2': 'dsa-with-SHA256',
  '2.16.840.1.101.3.4.3.17': 'ML-DSA-44', '2.16.840.1.101.3.4.3.18': 'ML-DSA-65', '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
};

/** Signature algorithm name of a DER certificate, or the raw OID if unknown. */
export function certSignatureAlgorithm(der) {
  try {
    const cert = readTLV(der, 0);           // Certificate SEQUENCE
    const tbs = readTLV(der, cert.start);   // tbsCertificate
    const alg = readTLV(der, tbs.end);      // signatureAlgorithm SEQUENCE
    const oid = readTLV(der, alg.start);    // OID
    if (oid.tag !== 0x06) return 'unknown';
    const s = decodeOID(der.subarray(oid.start, oid.end));
    return SIG_OIDS[s] || s;
  } catch {
    return 'unknown';
  }
}

// ---- SSH wire format ----
export class SshReader {
  constructor(buf) { this.buf = buf; this.pos = 0; }
  u32() { const v = this.buf.readUInt32BE(this.pos); this.pos += 4; return v; }
  bytes() { const n = this.u32(); const b = this.buf.subarray(this.pos, this.pos + n); this.pos += n; return b; }
  str() { return this.bytes().toString('latin1'); }
}

/** Parse an SSH public key blob -> { type, algorithm, curve, bits }. */
export function parseSshPublicBlob(blob) {
  const r = new SshReader(blob);
  const type = r.str();
  if (type === 'ssh-rsa') {
    r.bytes(); // e
    const n = r.bytes();
    let i = 0;
    while (i < n.length && n[i] === 0) i++;
    const bits = (n.length - i) * 8 - Math.clz32(n[i]) + 24;
    return { type, algorithm: 'rsa', bits };
  }
  const m = type.match(/ecdsa-sha2-(nistp\d+)/);
  if (m) return { type, algorithm: 'ecdsa', curve: m[1] };
  if (/ed25519/.test(type)) return { type, algorithm: 'ed25519', curve: 'Ed25519' };
  if (/ed448/.test(type)) return { type, algorithm: 'ed448', curve: 'Ed448' };
  if (type === 'ssh-dss') return { type, algorithm: 'dsa', bits: 1024 };
  return { type, algorithm: type };
}

/** Simple glob -> RegExp (supports **, *, ?). */
export function globToRegExp(glob) {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*' && glob[i + 1] === '*') { re += '.*'; i++; if (glob[i + 1] === '/') i++; }
    else if (c === '*') re += '[^/]*';
    else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp('^' + re + '$');
}
