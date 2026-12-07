// crypto-inventory: ignore-file
// TLS server configs: nginx, Apache, Caddy, HAProxy, OpenSSL conf, Node.js tls options.
import { basename } from 'node:path';
import { curveTier, isPQ, pqKind, normalizeCurve, tlsProtocolTier, worst } from '../tiers.js';

const NGINX_LIKE = /\.(conf|cfg|cnf|vhost)$|^(nginx|httpd|apache2?|haproxy|caddyfile)/i;
const CADDY_HAPROXY = /caddyfile|haproxy/i;
const NODE_CODE = /\.(m?[jt]sx?|cjs)$/i;
// Source code and docs are never server configs, even under a directory named nginx/caddy/...
const SOURCE_OR_DOC = /\.(go|py|m?[jt]sx?|cjs|rb|java|kt|rs|c|cc|cpp|h|php|cs|swift|md|mdx|rst|html?|txt|json|ya?ml|toml|svg)$/i;

// [regex, kind] - group 1 is the value list.
const CURVE_RULES = [
  [/^\s*ssl_ecdh_curve\s+([^;#]+)/, 'nginx'],
  [/^\s*SSLOpenSSLConfCmd\s+(?:Curves|Groups)\s+(\S+)/i, 'apache'],
  [/^\s*(?:ssl-default-(?:bind|server)-curves|Groups|Curves)\s*=?\s*([^#\n]+)/, 'haproxy/openssl'],
];
const CADDY_CURVES = /^\s*curves\s+([^#\n]+)/;
const HAPROXY_CURVES = /\scurves\s+(\S+)/;
const NODE_CURVE = /ecdhCurve\s*:\s*['"`]([^'"`]+)['"`]/;

const PROTO_RULES = [
  /^\s*ssl_protocols\s+([^;#]+)/, /^\s*SSLProtocol\s+([^#\n]+)/i,
  /\bssl-min-ver\s+(\S+)/, /^\s*protocols\s+([^#\n]+)/,
];
const NODE_PROTO = /(?:minVersion|secureProtocol)\s*:\s*['"`]([^'"`]+)['"`]/;
const CIPHER_RULES = [/^\s*ssl_ciphers\s+([^;#]+)/, /^\s*SSLCipherSuite\s+([^#\n]+)/i, /^\s*(?:ssl-default-(?:bind|server)-)?ciphers\s+([^#\n]+)/];
const WEAK_CIPHER = /(^|[:,\s])(?!!)[^:,\s]*(RC4|3DES|DES-CBC|EXPORT|NULL|MD5|aNULL)/i;

export function curvesFinding(file, line, value, source) {
  const curves = value.replace(/['"\[\]?*]/g, '').split(/[:,\/\s]+/).filter(Boolean).map((c) => normalizeCurve(c));
  const pq = curves.filter((c) => pqKind(c) === 'hybrid-kex');
  const tier = pq.length ? 'pq-hybrid' : worst(curves.map(curveTier));
  return {
    file, line, kind: 'tls-config', algorithm: 'ecdh-groups', detail: curves.map(normalizeCurve).join(', '), tier,
    note: pq.length ? `${source}: hybrid PQ group present (${pq.join(', ')})` : `${source}: no hybrid PQ group (consider X25519MLKEM768 where supported)`,
  };
}

export function detectTls(file, text) {
  const name = basename(file);
  const isConf = !SOURCE_OR_DOC.test(name) && (NGINX_LIKE.test(name) || /nginx|apache|httpd|haproxy|caddy/i.test(file));
  const isNode = NODE_CODE.test(name);
  if (!isConf && !isNode) return [];
  const out = [];
  const lines = text.split('\n');
  let hasTls = false, hasCurves = false;
  lines.forEach((raw, i) => {
    const ln = i + 1;
    const l = raw.replace(/^\s*#.*$/, '');
    if (!l.trim()) return;
    if (isConf) {
      if (/\b(ssl_certificate|SSLCertificateFile|ssl crt|\btls\b|ssl_protocols)\b/.test(l)) hasTls = true;
      for (const [re, src] of CURVE_RULES) {
        const m = l.match(re);
        if (m) { hasCurves = true; out.push(curvesFinding(file, ln, m[1], src)); break; }
      }
      const cm = CADDY_HAPROXY.test(file) && (/haproxy/i.test(file) ? l.match(HAPROXY_CURVES) : l.match(CADDY_CURVES));
      if (cm) { hasCurves = true; out.push(curvesFinding(file, ln, cm[1], 'caddy/haproxy')); }
      for (const re of PROTO_RULES) {
        const m = l.match(re);
        if (!m || (re === PROTO_RULES[3] && !CADDY_HAPROXY.test(file))) continue;
        const protos = m[1].trim().split(/\s+/).filter((p) => !p.startsWith('-'));
        out.push({ file, line: ln, kind: 'tls-config', algorithm: 'tls-protocols', detail: protos.join(' '), tier: worst(protos.map(tlsProtocolTier)), note: 'TLS versions enabled (< 1.2 is legacy)' });
        break;
      }
      for (const re of CIPHER_RULES) {
        const m = l.match(re);
        if (!m) continue;
        const weak = WEAK_CIPHER.test(m[1]);
        out.push({ file, line: ln, kind: 'tls-config', algorithm: 'tls-ciphers', detail: m[1].trim().slice(0, 60), tier: weak ? 'legacy' : 'info', note: weak ? 'weak cipher (RC4/3DES/EXPORT/NULL/MD5) allowed' : 'cipher list' });
        break;
      }
    }
    if (isNode) {
      const c = l.match(NODE_CURVE);
      if (c) { hasCurves = true; out.push(curvesFinding(file, ln, c[1], 'node tls ecdhCurve')); }
      const p = l.match(NODE_PROTO);
      if (p) out.push({ file, line: ln, kind: 'tls-config', algorithm: 'tls-protocols', detail: p[1], tier: tlsProtocolTier(p[1].replace(/_method$/, '').replace('_', '.')), note: 'node tls option' });
    }
  });
  if (isConf && hasTls && !hasCurves) {
    out.push(/caddy/i.test(file)
      ? { file, line: 0, kind: 'tls-default', algorithm: 'ecdh-groups', detail: 'Caddy default', tier: 'pq-hybrid', note: 'no curve list set: Caddy 2.10+ (Go 1.24+) offers X25519MLKEM768 by default' }
      : { file, line: 0, kind: 'tls-default', algorithm: 'ecdh-groups', detail: 'server default', tier: 'watch-ecc', note: 'no curve/group list set: the linked TLS library decides; OpenSSL 3.5+ defaults include X25519MLKEM768, older OpenSSL offers X25519/P-256 only. Check the OpenSSL version in production' });
  }
  return out;
}

// --- YAML TLS settings (Kubernetes / gateways) -------------------------------
// Envoy Gateway ClientTrafficPolicy `tls.ecdhCurves`, Envoy proxy `ecdh_curves`,
// Traefik `curvePreferences`, ingress-nginx ConfigMap `ssl-ecdh-curve`.
const YAML_FILE = /\.ya?ml$/i;
const YAML_KEYS = [
  [/^(\s*)(?:-\s+)?ecdhCurves\s*:\s*(.*)$/, 'envoy-gateway'],
  [/^(\s*)(?:-\s+)?ecdh_curves\s*:\s*(.*)$/, 'envoy'],
  [/^(\s*)(?:-\s+)?curvePreferences\s*:\s*(.*)$/, 'traefik'],
  [/^(\s*)(?:-\s+)?ssl-ecdh-curve\s*:\s*(.*)$/, 'ingress-nginx'],
];

/** Reads an inline value ([a, b] or "a:b") or the block list ("- a") that follows. */
function yamlList(lines, i, indent, inline) {
  const v = inline.replace(/\s+#.*$/, '').trim();
  if (v) return v.replace(/^\[|\]$/g, '').replace(/['"]/g, '');
  const items = [];
  for (let j = i + 1; j < lines.length; j++) {
    const m = lines[j].match(/^(\s*)-\s+['"]?([^'"#\s]+)/);
    if (!m) { if (lines[j].trim() === '' || /^\s*#/.test(lines[j])) continue; break; }
    if (m[1].length < indent) break;
    items.push(m[2]);
  }
  return items.join(',');
}

export function detectYamlTls(file, text) {
  if (!YAML_FILE.test(basename(file))) return [];
  const out = [];
  const lines = text.split('\n');
  lines.forEach((raw, i) => {
    if (/^\s*#/.test(raw)) return;
    for (const [re, src] of YAML_KEYS) {
      const m = raw.match(re);
      if (!m) continue;
      const value = yamlList(lines, i, m[1].length, m[2]);
      if (value) out.push(curvesFinding(file, i + 1, value, src));
      break;
    }
  });
  return out;
}

// --- TOML TLS settings (Traefik `[tls.options.x] curvePreferences = [...]`) --------
const TOML_KEY = /^\s*(curvePreferences|curve_preferences|ecdhCurves|ecdh_curves|groups)\s*=\s*(.*)$/;

export function detectTomlTls(file, text) {
  if (!/\.toml$/i.test(basename(file))) return [];
  const out = [];
  const lines = text.split('\n');
  lines.forEach((raw, i) => {
    const m = raw.replace(/\s+#.*$/, '').match(TOML_KEY);
    if (!m) return;
    let v = m[2];
    if (v.startsWith('[') && !v.includes(']')) {
      for (let j = i + 1; j < Math.min(lines.length, i + 20); j++) { v += ' ' + lines[j].replace(/\s+#.*$/, ''); if (lines[j].includes(']')) break; }
    }
    if (v.trim()) out.push(curvesFinding(file, i + 1, v, 'toml'));
  });
  return out;
}
