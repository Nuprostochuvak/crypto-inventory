// crypto-inventory: ignore-file
// JWT/JWS algorithm usage in code and config (jsonwebtoken, jose, env files, YAML/JSON/TOML).
import { basename } from 'node:path';
import { JWT_ALGS, jwtTier } from '../tiers.js';

const ALG_RE = /\b(ES256K|ES256|ES384|ES512|EdDSA|RS256|RS384|RS512|PS256|PS384|PS512|HS256|HS384|HS512)\b/g;
const CONTEXT_RE = /alg|jwt|jws|jwk|jose|token|sign|verify|issuer|oidc|auth/i;
const FILE_RE = /\.(m?[jt]sx?|cjs|py|go|java|kt|rb|php|cs|rs|ya?ml|json|toml|ini|properties|conf|env)$|^\.env(\..+)?$|\.env\./i;

export const isJwtCandidate = (file) => FILE_RE.test(basename(file));

export function detectJwt(file, text) {
  if (!isJwtCandidate(file)) return [];
  const out = [];
  text.split('\n').forEach((l, i) => {
    if (l.length > 2000) return; // minified blobs
    for (const m of l.matchAll(ALG_RE)) {
      const alg = m[1];
      const quoted = /['"`]/.test(l[m.index - 1] || '') || /=$/.test(l.slice(0, m.index).trimEnd());
      if (!quoted && !CONTEXT_RE.test(l)) continue;
      const meta = JWT_ALGS[alg];
      out.push({
        file, line: i + 1, kind: 'jwt-alg', algorithm: alg, detail: meta.curve || (meta.algorithm === 'rsa' ? 'RSA (size from key)' : meta.algorithm),
        tier: jwtTier(alg), note: meta.algorithm === 'hmac' ? 'symmetric HMAC; not affected by ECC news (check secret length)' : 'JWS signing algorithm',
      });
    }
  });
  return out;
}
