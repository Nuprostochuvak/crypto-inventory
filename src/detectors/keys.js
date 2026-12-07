// crypto-inventory: ignore-file
// Detects X.509 certificates (PEM/DER/bundles), PEM keys, OpenSSH private keys and SSH public keys.
// Never emits key material: only algorithm, size/curve, fingerprints of PUBLIC data, and paths.
import { X509Certificate, createPrivateKey, createPublicKey } from 'node:crypto';
import { classify, worst, normalizeCurve, CHROME_P256_CA_DISTRUST } from '../tiers.js';
import { lineAt, keyFingerprint, sshFingerprint, certSignatureAlgorithm, SshReader, parseSshPublicBlob } from '../util.js';

const PEM_RE = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
const SSH_PUB_RE = /(?:^|[\s,])((?:sk-)?(?:ssh-ed25519|ssh-ed448|ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521))(?:@openssh\.com)?)\s+(AAAA[A-Za-z0-9+/]+={0,2})/gm;
const KEYSTORE_EXT = /\.(p12|pfx|jks|keystore|bcfks)$/i;
const DER_EXT = /\.(der|cer|crt|cert)$/i;

const EC_OIDS = {
  '2a8648ce3d030107': 'P-256', '2b81040022': 'P-384', '2b81040023': 'P-521', '2b8104000a': 'secp256k1',
  '2b81040021': 'P-224', '2a8648ce3d030101': 'P-192', '2b8104001c': 'secp128r1', '2b81040006': 'secp112r1',
  '2b81040001': 'sect163k1', '2b8104000f': 'sect163r2', '2b8104001a': 'sect233k1', '2b8104001b': 'sect233r1',
  '2b81040010': 'sect283k1', '2b81040011': 'sect283r1', '2b81040024': 'sect409k1', '2b81040025': 'sect409r1',
  '2b81040026': 'sect571k1', '2b81040027': 'sect571r1',
  '2b2403030208010107': 'brainpoolP256r1', '2b240303020801010b': 'brainpoolP384r1', '2b240303020801010d': 'brainpoolP512r1',
};
const ID_EC_PUBLIC_KEY = Buffer.from('06072a8648ce3d0201', 'hex');

/** Curve of an EC key read from its SPKI DER. Node aborts the process (native assert, not an exception)
 *  on asymmetricKeyDetails for curves it cannot describe, e.g. binary curves in test vectors. */
export function ecCurveFromSpki(der) {
  const i = der.indexOf(ID_EC_PUBLIC_KEY);
  if (i < 0) return undefined;
  const j = i + ID_EC_PUBLIC_KEY.length;
  if (der[j] !== 0x06) return 'explicit-params';
  const oid = der.subarray(j + 2, j + 2 + der[j + 1]).toString('hex');
  return EC_OIDS[oid] || `unknown-curve:${oid}`;
}

/** Describe a KeyObject -> { algorithm, curve, bits }. */
export function describeKey(key) {
  const algorithm = key.asymmetricKeyType;
  if (algorithm === 'ec') {
    let curve;
    try {
      const pub = key.type === 'private' ? createPublicKey(key) : key;
      curve = ecCurveFromSpki(pub.export({ type: 'spki', format: 'der' }));
    } catch { curve = undefined; }
    return { algorithm, curve: normalizeCurve(curve) || curve, bits: undefined };
  }
  const d = key.asymmetricKeyDetails || {};
  return { algorithm, curve: normalizeCurve(d.namedCurve) || (/^(ed|x)\d+/.test(algorithm) ? algorithm.replace(/^ed/, 'Ed').replace(/^x/, 'X') : undefined), bits: d.modulusLength };
}

export function certFinding(file, line, cert) {
  const k = describeKey(cert.publicKey);
  const sig = certSignatureAlgorithm(cert.raw);
  // validToDate is Node 22.10+; validTo (a string) works on every supported version.
  const validTo = cert.validTo ? new Date(cert.validTo) : null;
  const expired = validTo && !isNaN(validTo) ? validTo < new Date() : false;
  const cn = (cert.subject.match(/CN=([^\n]+)/) || [])[1] || cert.subject.split('\n')[0];
  // Chrome stops trusting CA keys on ECDSA P-256 from 2027-03-15; any CA in the chain counts.
  const selfSigned = cert.subject === cert.issuer;
  const p256Ca = cert.ca && k.curve === 'P-256';
  // An intermediate is what browsers meet in the chain: legacy. A self-signed root is often a private
  // dev CA (mkcert, test PKI), so it stays watch-ecc with the same warning.
  const p256Intermediate = p256Ca && !selfSigned;
  return {
    file, line, kind: 'certificate', algorithm: k.algorithm,
    detail: k.curve || (k.bits ? `${k.bits} bits` : ''),
    tier: p256Intermediate ? 'legacy' : classify({ ...k, sigHash: sig }),
    ...(cert.ca ? { ca: true } : {}),
    note: `${p256Intermediate ? `intermediate CA key on P-256: Chrome stops trusting it on ${CHROME_P256_CA_DISTRUST}, so every chain through it breaks; ` : p256Ca ? `root CA key on P-256: if publicly trusted, Chrome stops trusting it on ${CHROME_P256_CA_DISTRUST}; ` : cert.ca ? 'CA; ' : ''}CN=${cn}; sig=${sig}; expires ${validTo && !isNaN(validTo) ? validTo.toISOString().slice(0, 10) : 'unknown'}${expired ? ' (EXPIRED)' : ''}; sha256 ${cert.fingerprint256.slice(0, 23)}...`,
  };
}

function keyFinding(file, line, kind, key, fp) {
  const k = describeKey(key);
  return { file, line, kind, algorithm: k.algorithm, detail: k.curve || (k.bits ? `${k.bits} bits` : ''), tier: classify(k), note: fp };
}

const exposure = (file, line, algorithm, fp) => ({
  file, line, kind: 'private-key-exposure', algorithm: algorithm || 'unknown', detail: '',
  tier: 'secret-exposure', note: `private key in scanned tree; rotate it and purge from history${fp ? ` (${fp})` : ''}`,
});

/** Parse the unencrypted public part of an "openssh-key-v1" private key. */
export function parseOpenSshPrivate(b64) {
  const buf = Buffer.from(b64.replace(/\s+/g, ''), 'base64');
  const magic = 'openssh-key-v1\0';
  if (buf.subarray(0, magic.length).toString('latin1') !== magic) return null;
  const r = new SshReader(buf);
  r.pos = magic.length;
  const cipher = r.str(); r.str(); r.bytes(); // ciphername, kdfname, kdfoptions
  r.u32(); // number of keys
  const pub = r.bytes();
  return { ...parseSshPublicBlob(pub), fingerprint: sshFingerprint(pub), encrypted: cipher !== 'none' };
}

/** True if the PEM body is real base64 data (skips templates/placeholders like `${b64}`). */
export function looksLikePemBody(block) {
  const body = block.replace(/-----[^-]+-----/g, '').split('\n').filter((l) => !l.includes(':')).join('').replace(/\s+/g, '');
  return /^[A-Za-z0-9+/=]{64,}$/.test(body);
}

function scanPemBlock(file, line, label, block, out) {
  if (!looksLikePemBody(block)) return;
  try {
    if (/CERTIFICATE$/.test(label) && !/REQUEST/.test(label)) {
      out.push(certFinding(file, line, new X509Certificate(block)));
    } else if (label === 'OPENSSH PRIVATE KEY') {
      const body = block.replace(/-----[^-]+-----/g, '');
      const k = parseOpenSshPrivate(body);
      if (k?.curve) k.curve = normalizeCurve(k.curve);
      if (k) {
        out.push({ file, line, kind: 'private-key', algorithm: k.algorithm, detail: k.curve || (k.bits ? `${k.bits} bits` : ''), tier: classify(k), note: `OpenSSH ${k.type}${k.encrypted ? ' (passphrase-protected)' : ''}; ${k.fingerprint}` });
      }
      out.push(exposure(file, line, k?.algorithm, k?.fingerprint));
    } else if (/PRIVATE KEY$/.test(label)) {
      let key = null;
      try { key = createPrivateKey(block); } catch { /* encrypted or unsupported */ }
      const fp = key ? keyFingerprint(createPublicKey(key)) : undefined;
      if (key) out.push(keyFinding(file, line, 'private-key', key, `${label}; ${fp}`));
      else out.push({ file, line, kind: 'private-key', algorithm: /^(RSA|EC|DSA)/.test(label) ? label.split(' ')[0].toLowerCase() : 'unknown', detail: '', tier: /^DSA/.test(label) ? 'legacy' : 'info', note: `${label} (encrypted or unparsed)` });
      out.push(exposure(file, line, key?.asymmetricKeyType, fp));
    } else if (/PUBLIC KEY$/.test(label)) {
      const key = createPublicKey(block);
      out.push(keyFinding(file, line, 'public-key', key, keyFingerprint(key)));
    }
  } catch (e) {
    out.push({ file, line, kind: 'parse-error', algorithm: '', detail: '', tier: 'info', note: `could not parse ${label}: ${e.code || e.message}` });
  }
}

/** Main entry: scan one file's buffer. */
export function detectKeys(file, buf, isText) {
  const out = [];
  if (KEYSTORE_EXT.test(file)) {
    return [{ file, line: 0, kind: 'keystore', algorithm: 'unknown', detail: '', tier: 'secret-exposure', note: 'keystore file (PKCS#12/JKS) usually holds private keys; contents not parsed' }];
  }
  if (!isText) {
    if (!DER_EXT.test(file)) return out;
    try { out.push(certFinding(file, 0, new X509Certificate(buf))); } catch { /* not a DER cert */ }
    return out;
  }
  const text = buf.toString('utf8');
  if (text.includes('-----BEGIN ')) {
    for (const m of text.matchAll(PEM_RE)) scanPemBlock(file, lineAt(text, m.index), m[1], m[0], out);
  }
  for (const m of text.matchAll(SSH_PUB_RE)) {
    try {
      const blob = Buffer.from(m[2], 'base64');
      const k = parseSshPublicBlob(blob);
      if (k.curve) k.curve = normalizeCurve(k.curve);
      if (!k.type.includes(m[1].replace(/^sk-|@openssh\.com$/g, '').split('@')[0])) continue; // blob/type mismatch
      out.push({ file, line: lineAt(text, m.index + m[0].indexOf(m[1])), kind: 'ssh-public-key', algorithm: k.algorithm, detail: k.curve || (k.bits ? `${k.bits} bits` : ''), tier: worst([classify(k), k.type === 'ssh-rsa' && k.bits < 2048 ? 'legacy' : 'info']), note: `${m[1]} ${sshFingerprint(blob)}` });
    } catch { /* not a real key */ }
  }
  return out;
}
