// crypto-inventory: ignore-file
// OIDC / JWKS check: which algorithms an identity provider signs tokens with, and which keys it
// publishes. Reads only the public discovery document and JWKS (two GET requests).
import { jwtTier, curveTier, rsaTier, pqKind } from './tiers.js';

const b64len = (s) => Math.floor((String(s || '').replace(/=+$/, '').length * 3) / 4);

/** issuer URL or full discovery URL -> discovery URL. */
export function discoveryUrl(issuer) {
  const u = String(issuer).trim();
  if (/\/\.well-known\//.test(u)) return u;
  return (/^https?:\/\//.test(u) ? u : `https://${u}`).replace(/\/+$/, '') + '/.well-known/openid-configuration';
}

async function getJson(url, timeout) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), timeout);
  try {
    const r = await fetch(url, { signal: ctl.signal, headers: { accept: 'application/json', 'user-agent': 'crypto-inventory' }, redirect: 'follow' });
    if (!r.ok) throw new Error(`HTTP ${r.status} for ${url}`);
    return await r.json();
  } finally { clearTimeout(t); }
}

/** Tier for one JWK: kty/crv/n size, or a PQ algorithm. */
export function jwkFinding(where, k, i) {
  const alg = k.alg || '';
  let detail, tier;
  if (pqKind(alg) || /^(AKP|ML-DSA)/i.test(k.kty || '')) { detail = alg || k.kty; tier = 'pq-other'; }
  else if (k.kty === 'EC') { detail = k.crv; tier = curveTier(k.crv); }
  else if (k.kty === 'OKP') { detail = k.crv; tier = curveTier(k.crv); }
  else if (k.kty === 'RSA') { const bits = b64len(k.n) * 8; detail = `${bits} bits`; tier = rsaTier(bits); }
  else if (k.kty === 'oct') { detail = 'symmetric'; tier = 'secret-exposure'; }
  else { detail = k.kty || '?'; tier = 'info'; }
  return {
    file: where, line: i + 1, kind: 'jwks-key', algorithm: (k.kty || '?').toLowerCase(), detail: `${detail}${alg ? `, ${alg}` : ''}`, tier,
    note: `${k.kty === 'oct' ? 'a symmetric key is published in a public JWKS: treat it as leaked; ' : ''}kid=${k.kid || '-'}; use=${k.use || '-'}`, context: 'live',
  };
}

export async function checkOidc(issuer, { timeout = 8000 } = {}) {
  const url = discoveryUrl(issuer);
  const where = url.replace(/\/\.well-known\/.*$/, '');
  let cfg;
  try { cfg = await getJson(url, timeout); }
  catch (e) { return [{ file: where, line: 0, kind: 'oidc', algorithm: 'discovery', detail: 'failed', tier: 'info', note: String(e.message).slice(0, 160), context: 'live' }]; }
  const out = [];
  const lists = {
    id_token_signing_alg_values_supported: 'ID token signing',
    userinfo_signing_alg_values_supported: 'userinfo signing',
    request_object_signing_alg_values_supported: 'request object signing',
    token_endpoint_auth_signing_alg_values_supported: 'client assertion signing',
  };
  for (const [key, label] of Object.entries(lists)) {
    for (const alg of cfg[key] || []) {
      out.push({
        file: where, line: 0, kind: 'oidc-alg', algorithm: alg, detail: label,
        tier: alg === 'none' ? 'legacy' : pqKind(alg) ? 'pq-other' : jwtTier(alg),
        note: alg === 'none' ? `"none" advertised for ${label}: unsigned tokens accepted` : `${label} algorithm advertised in discovery`, context: 'live',
      });
    }
  }
  if (cfg.jwks_uri) {
    try {
      const jwks = await getJson(cfg.jwks_uri, timeout);
      (jwks.keys || []).forEach((k, i) => out.push(jwkFinding(cfg.jwks_uri, k, i)));
    } catch (e) {
      out.push({ file: cfg.jwks_uri, line: 0, kind: 'oidc', algorithm: 'jwks', detail: 'failed', tier: 'info', note: String(e.message).slice(0, 160), context: 'live' });
    }
  }
  return out;
}
