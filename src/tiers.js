// crypto-inventory: ignore-file
// Risk tiers: the single place where "how worried should I be" is decided.
//
//   secret-exposure  private key material found inside the scanned tree
//   legacy           RSA < 2048, DSA, SHA-1 signatures, TLS < 1.2, other weak primitives
//   watch-ecc        curves on the NSA (Dec 2, 2026) inventory list: everything except
//                    P-384/P-521, plus EdDSA. Also the subject of an UNCONFIRMED Dec 2026
//                    claim of an AI-found classical attack. Not "broken": watch and inventory.
//   ok-for-now       P-384, P-521, RSA >= 2048 (>= 3072 recommended)
//   pq-hybrid        hybrid post-quantum key exchange (X25519MLKEM768, mlkem768x25519...) (positive)
//   pq-other         pure PQ primitives: ML-KEM, ML-DSA, SLH-DSA (positive, but not a deployed hybrid)
//   info             context with no direct risk (HMAC JWT, TLS 1.2/1.3, unknown RSA size)

export const TIERS = ['secret-exposure', 'legacy', 'watch-ecc', 'ok-for-now', 'pq-hybrid', 'pq-other', 'info'];

export const TIER_NOTES = {
  'secret-exposure': 'Private key material in the scanned tree. Rotate the key and remove it from history.',
  legacy: 'Weak by today\'s standards regardless of quantum news. Replace.',
  'watch-ecc': 'On the NSA Dec 2026 inventory list (ECC other than P-384/P-521, plus EdDSA); also named in an unconfirmed claim of a classical attack. Inventory it; plan a swap path.',
  'ok-for-now': 'Not on the NSA inventory list. Still quantum-vulnerable long term; keep it swappable.',
  'pq-hybrid': 'Hybrid post-quantum key exchange configured. Good.',
  'pq-other': 'Post-quantum primitive (ML-KEM, ML-DSA, SLH-DSA) used directly. Good, but not by itself a hybrid key exchange.',
  info: 'Context only.',
};

/** Lower number = more severe. Used for sorting and for combining several algorithms. */
export const severity = (tier) => TIERS.indexOf(tier);
export const worst = (tiers) => tiers.reduce((a, b) => (severity(b) < severity(a) ? b : a), 'info');

// Canonical curve names. Keys are lowercased aliases.
const CURVE_ALIASES = {
  'p-256': 'P-256', p256: 'P-256', secp256r1: 'P-256', prime256v1: 'P-256', nistp256: 'P-256',
  'p-384': 'P-384', p384: 'P-384', secp384r1: 'P-384', nistp384: 'P-384',
  'p-521': 'P-521', p521: 'P-521', secp521r1: 'P-521', nistp521: 'P-521',
  'p-224': 'P-224', secp224r1: 'P-224', 'p-192': 'P-192', prime192v1: 'P-192',
  secp256k1: 'secp256k1', 'p-256k': 'secp256k1',
  curvep256: 'P-256', curvep384: 'P-384', curvep521: 'P-521', 'tls.curvep256': 'P-256', 'tls.curvep384': 'P-384', 'tls.curvep521': 'P-521',
  'tls.x25519': 'X25519', x25519mlkem768: 'X25519MLKEM768', 'tls.x25519mlkem768': 'X25519MLKEM768', x25519_mlkem768: 'X25519MLKEM768',
  secp256r1mlkem768: 'SecP256r1MLKEM768', 'tls.secp256r1mlkem768': 'SecP256r1MLKEM768',
  secp384r1mlkem1024: 'SecP384r1MLKEM1024', 'tls.secp384r1mlkem1024': 'SecP384r1MLKEM1024',
  x25519: 'X25519', curve25519: 'X25519', ed25519: 'Ed25519', x448: 'X448', ed448: 'Ed448', eddsa: 'EdDSA',
  bn254: 'BN254', bn256: 'BN254', alt_bn128: 'BN254', bn128: 'BN254', 'alt-bn128': 'BN254', 'bls12-381': 'BLS12-381', bls12_381: 'BLS12-381', bls12381: 'BLS12-381',
  brainpoolp256r1: 'brainpoolP256r1', brainpoolp384r1: 'brainpoolP384r1', brainpoolp512r1: 'brainpoolP512r1',
};

export function normalizeCurve(name) {
  if (!name) return null;
  return CURVE_ALIASES[String(name).toLowerCase()] || String(name);
}

const PQ_RE = /ml-?kem|mlkem|kyber|sntrup|x25519mlkem|secp256r1mlkem|secp384r1mlkem|ml-?dsa|slh-?dsa|dilithium|sphincs/i;
const HYBRID_RE = /x25519[_-]?(?:ml-?kem|kyber)|(?:ml-?kem|kyber)\d*[_-]?x25519|secp\d+r1[_-]?mlkem|sntrup\d*x25519|mlkem\d+(?:nist)?p\d+/i;
const PQ_SIG_RE = /ml-?dsa|slh-?dsa|dilithium|sphincs|falcon-?\d/i;
export const isPQ = (name) => PQ_RE.test(String(name));
/** 'hybrid-kex' | 'signature' | 'kem' | null */
export function pqKind(name) {
  const s = String(name);
  if (HYBRID_RE.test(s)) return 'hybrid-kex';
  if (PQ_SIG_RE.test(s)) return 'signature';
  return PQ_RE.test(s) ? 'kem' : null;
}
export const pqTier = (name) => (pqKind(name) === 'hybrid-kex' ? 'pq-hybrid' : 'pq-other');

/** Tier for an elliptic curve (any alias). */
/** Extra context for curves with a dated, public deprecation. */
export const CURVE_NOTES = {
  BN254: 'Ethereum Foundation advisory (2026-12-06): treat BN254 as insecure, also against classical attackers; migrate SNARK verifiers to a stronger curve (e.g. BLS12-381)',
};
export const CHROME_P256_CA_DISTRUST = '2027-03-15';

/** Where each tier's rule comes from (shown in reports, SARIF and CBOM). */
export const TIER_SOURCES = {
  'secret-exposure': 'CWE-798 / CWE-321: private keys and secrets must not live in source',
  legacy: 'NIST SP 800-131A Rev. 2 (deprecated/disallowed algorithms and key sizes)',
  'watch-ecc': 'NSA/ONCD/CISA advisory of 2026-12-02: inventory elliptic curves other than P-384/P-521, plus EdDSA',
  'ok-for-now': 'CNSA 2.0 transition: classical but not on the 2026-12 watch list',
  'pq-hybrid': 'FIPS 203 ML-KEM in hybrid key exchange (draft-ietf-tls-ecdhe-mlkem)',
  'pq-other': 'FIPS 203/204/205 (ML-KEM, ML-DSA, SLH-DSA)',
  info: 'inventory only',
};

export function curveTier(curve) {
  const c = normalizeCurve(curve);
  if (isPQ(c)) return pqTier(c);
  if (c === 'P-384' || c === 'P-521') return 'ok-for-now';
  if (c === 'P-192' || /^sect\d|^secp1[0-6]\d/.test(c)) return 'legacy'; // short or binary curves
  if (c === 'BN254') return 'legacy'; // Ethereum Foundation advisory, 2026-12-06: treat as insecure against classical attackers
  return 'watch-ecc';
}

/** Tier for an RSA modulus size; unknown size -> info. */
export function rsaTier(bits) {
  if (!bits) return 'info';
  return bits < 2048 ? 'legacy' : 'ok-for-now';
}

/**
 * Generic classifier. algorithm: 'rsa' | 'ec' | 'ed25519' | 'dsa' | 'x25519' | ... ;
 * curve and bits optional. sigHash flags SHA-1 signatures as legacy.
 */
export function classify({ algorithm, curve, bits, sigHash } = {}) {
  const a = String(algorithm || '').toLowerCase();
  const tiers = [];
  if (sigHash && /sha-?1(?!\d)|md5|md2/i.test(sigHash)) tiers.push('legacy');
  if (isPQ(a) || (curve && isPQ(curve))) tiers.push(pqTier(curve && isPQ(curve) ? curve : a));
  else if (a.startsWith('rsa')) tiers.push(rsaTier(bits));
  else if (a === 'dsa' || a === 'dss' || a === 'ssh-dss') tiers.push('legacy');
  else if (a === 'ec' || a === 'ecdsa' || a === 'ecdh') tiers.push(curve ? curveTier(curve) : 'watch-ecc');
  else if (/^(ed|x)(25519|448)$|^eddsa$/.test(a)) tiers.push('watch-ecc');
  else if (a === 'dh') tiers.push(bits && bits < 2048 ? 'legacy' : 'info');
  else if (curve) tiers.push(curveTier(curve));
  else tiers.push('info');
  return worst(tiers);
}

// JWS "alg" values -> what they mean.
export const JWT_ALGS = {
  ES256: { algorithm: 'ecdsa', curve: 'P-256' }, ES256K: { algorithm: 'ecdsa', curve: 'secp256k1' },
  ES384: { algorithm: 'ecdsa', curve: 'P-384' }, ES512: { algorithm: 'ecdsa', curve: 'P-521' },
  EdDSA: { algorithm: 'eddsa', curve: 'Ed25519/Ed448' }, Ed25519: { algorithm: 'ed25519', curve: 'Ed25519' },
  RS256: { algorithm: 'rsa' }, RS384: { algorithm: 'rsa' }, RS512: { algorithm: 'rsa' },
  PS256: { algorithm: 'rsa' }, PS384: { algorithm: 'rsa' }, PS512: { algorithm: 'rsa' },
  HS256: { algorithm: 'hmac' }, HS384: { algorithm: 'hmac' }, HS512: { algorithm: 'hmac' },
  none: { algorithm: 'none' },
};

export function jwtTier(alg) {
  const m = JWT_ALGS[alg];
  if (!m) return 'info';
  if (alg === 'none') return 'legacy';
  return classify(m);
}

/** TLS protocol version token -> tier. */
export function tlsProtocolTier(token) {
  const t = token.toLowerCase().replace(/[^a-z0-9.]/g, '');
  if (/^sslv?[23]|^tlsv?1(\.0)?$|^tlsv?1\.1$|^tls1[01]$/.test(t)) return 'legacy';
  return 'info';
}
