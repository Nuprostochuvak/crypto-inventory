// crypto-inventory: ignore-file
// Machine formats: SARIF 2.1.0 (GitHub code scanning), CycloneDX 1.6 CBOM, and baselines.
// Like every other output, none of these ever contain key material: only algorithm names,
// sizes/curves, paths and public fingerprints.
import { createHash, randomUUID } from 'node:crypto';
import { basename } from 'node:path';
import { TIERS, TIER_NOTES, TIER_SOURCES, worst, pqKind, normalizeCurve } from './tiers.js';

const VERSION = '0.3.0';
const HOME = 'https://github.com/Nuprostochuvak/crypto-inventory';

// ---- baseline ---------------------------------------------------------------
/** Stable across line moves: path, kind, algorithm, detail, tier. */
export const fingerprint = (f) => createHash('sha256').update([f.file, f.kind, f.algorithm, f.detail, f.tier].join('|')).digest('hex').slice(0, 20);

export function makeBaseline(findings) {
  const fingerprints = {};
  for (const f of findings) { const k = fingerprint(f); fingerprints[k] = (fingerprints[k] || 0) + 1; }
  return { tool: 'crypto-inventory', baselineVersion: 1, createdAt: new Date().toISOString(), count: findings.length, fingerprints };
}

/** Sets f.new on every finding. A fingerprint seen n times in the baseline covers its first n occurrences. */
export function applyBaseline(findings, baseline) {
  const left = { ...(baseline && baseline.fingerprints) };
  for (const f of findings) {
    const k = fingerprint(f);
    if (left[k] > 0) { left[k]--; f.new = false; } else f.new = true;
  }
  return findings.filter((f) => f.new);
}

// ---- SARIF --------------------------------------------------------------------
const LEVEL = { 'secret-exposure': 'error', legacy: 'error', 'watch-ecc': 'warning', 'ok-for-now': 'note', 'pq-hybrid': 'note', 'pq-other': 'note', info: 'none' };
const SEC = { 'secret-exposure': '8.0', legacy: '6.0', 'watch-ecc': '4.0', 'ok-for-now': '2.0', 'pq-hybrid': '0.0', 'pq-other': '0.0', info: '0.0' };

export function toSarif(result, { includeInfo = false } = {}) {
  const findings = result.findings.filter((f) => includeInfo || (f.tier !== 'info' && !f.tier.startsWith('pq-')));
  const rules = TIERS.map((t) => ({
    id: t, name: t.replace(/(^|-)(\w)/g, (_, a, b) => b.toUpperCase()),
    shortDescription: { text: `crypto-inventory: ${t}` }, fullDescription: { text: `${TIER_NOTES[t]} Source: ${TIER_SOURCES[t]}` },
    helpUri: `${HOME}#risk-tiers`, defaultConfiguration: { level: LEVEL[t] === 'none' ? 'note' : LEVEL[t] },
    properties: { tags: ['security', 'cryptography'], 'security-severity': SEC[t] },
  }));
  return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'crypto-inventory', version: VERSION, informationUri: HOME, rules } },
      results: findings.map((f) => ({
        ruleId: f.tier, ruleIndex: TIERS.indexOf(f.tier), level: LEVEL[f.tier] === 'none' ? 'note' : LEVEL[f.tier],
        message: { text: `${f.kind} ${f.algorithm}${f.detail ? ` (${f.detail})` : ''}: ${f.note}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: Math.max(1, f.line || 1) } } }],
        partialFingerprints: { 'cryptoInventory/v1': fingerprint(f) },
        properties: { kind: f.kind, context: f.context, ...(f.source ? { source: f.source } : {}), ...(f.triage ? { triage: f.triage } : {}) },
      })),
    }],
  }, null, 2) + '\n';
}

// ---- CycloneDX 1.6 CBOM -----------------------------------------------------
const slug = (s) => String(s).toLowerCase().replace(/[^a-z0-9.]+/g, '-').replace(/^-|-$/g, '');

function quantumLevel(name) {
  const k = pqKind(name);
  if (!k) return 0;
  const n = String(name).match(/(512|768|1024|44|65|87)/);
  return n ? { 512: 1, 768: 3, 1024: 5, 44: 2, 65: 3, 87: 5 }[n[1]] : undefined;
}

/** Map one finding to algorithm descriptors: [{ name, primitive, curve?, size? }]. */
export function algorithmsOf(f) {
  const a = String(f.algorithm).toLowerCase();
  const d = f.detail || '';
  const bits = +(d.match(/^(\d+) bits/) || [])[1] || undefined;
  if (f.kind === 'jwt-alg') return [{ name: f.algorithm, primitive: /^HS/.test(f.algorithm) ? 'mac' : 'signature', curve: /^P-|secp|Ed/.test(d) ? d : undefined }];
  if (a === 'ecdh-groups' || a === 'kexalgorithms') {
    return d.split(/,\s*/).filter((g) => g && !/^(server default|caddy default|set from variable)$|^Go |^TLSv|^SSLv/i.test(g))
      .map((g) => ({ name: normalizeCurve(g), primitive: pqKind(g) ? 'kem' : 'key-agree' }));
  }
  if (a === 'hostkeyalgorithms' || a === 'pubkeyacceptedalgorithms') return d.split(',').filter(Boolean).map((g) => ({ name: g, primitive: 'signature' }));
  if (['tls-protocols', 'tls-ciphers', 'host-key-file'].includes(a)) return [];
  if (a === 'hybrid-kex') return [{ name: d, primitive: 'kem' }];
  if (a === 'ml-kem') return [{ name: /768|1024|512/.test(d) ? `ML-KEM-${d.match(/768|1024|512/)[0]}` : 'ML-KEM', primitive: 'kem' }];
  if (a === 'pq-signature') return [{ name: d, primitive: 'signature' }];
  if (a === 'rsa' || a === 'rsa-pss') return [{ name: bits ? `RSA-${bits}` : 'RSA', primitive: f.kind === 'certificate' ? 'signature' : 'pke', size: bits }];
  if (a === 'ed25519' || a === 'ed448' || a === 'eddsa') return [{ name: d && d !== 'Ed25519/Ed448' ? d : 'EdDSA', primitive: 'signature' }];
  if (a === 'x25519' || a === 'x448' || a === 'ecdh') return [{ name: a === 'ecdh' ? `ECDH-${d}` : d || a.toUpperCase(), primitive: 'key-agree', curve: d || undefined }];
  if (a === 'ec' || a === 'ecdsa') return [{ name: d ? `EC-${d}` : 'EC', primitive: a === 'ecdsa' ? 'signature' : 'other', curve: d || undefined }];
  if (a === 'dsa') return [{ name: 'DSA', primitive: 'signature' }];
  if (a === 'dh') return [{ name: 'DH', primitive: 'key-agree', size: bits }];
  return [{ name: f.algorithm, primitive: 'unknown' }];
}

const occ = (f) => ({ location: f.file, line: f.line || undefined, additionalContext: `${f.kind}; ${f.context || 'code'}` });

export function toCbom(result) {
  const comps = new Map();
  const add = (ref, make, f, tier) => {
    if (!comps.has(ref)) comps.set(ref, { c: make(), occ: [], tiers: [] });
    const e = comps.get(ref);
    if (e.occ.length < 1000) e.occ.push(occ(f));
    e.tiers.push(tier);
  };
  const exposed = new Set(result.findings.filter((f) => f.tier === 'secret-exposure').map((f) => f.file));
  for (const f of result.findings) {
    if (f.kind === 'private-key-exposure' || f.kind === 'parse-error') continue;
    const algs = algorithmsOf(f);
    const algRefs = algs.map((al) => {
      const ref = `crypto/algorithm/${slug(al.name)}`;
      add(ref, () => ({
        type: 'cryptographic-asset', 'bom-ref': ref, name: al.name,
        cryptoProperties: { assetType: 'algorithm', algorithmProperties: {
          primitive: al.primitive, ...(al.curve ? { curve: al.curve } : {}), ...(al.size ? { parameterSetIdentifier: String(al.size) } : {}),
          executionEnvironment: 'software-plain-ram', ...(quantumLevel(al.name) !== undefined ? { nistQuantumSecurityLevel: quantumLevel(al.name) } : {}),
        } },
      }), f, f.tier);
      return ref;
    });
    if (f.kind === 'certificate' || f.kind === 'tls-chain') {
      const cn = (f.note.match(/CN=([^;]+)/) || [])[1] || f.file;
      const fp = (f.note.match(/sha256 ([0-9A-F:]+)/) || [])[1] || `${f.file}:${f.line}`;
      const exp = (f.note.match(/expires (\d{4}-\d{2}-\d{2})/) || [])[1];
      const ref = `crypto/certificate/${slug(fp)}`;
      add(ref, () => ({
        type: 'cryptographic-asset', 'bom-ref': ref, name: cn,
        cryptoProperties: { assetType: 'certificate', certificateProperties: {
          subjectName: `CN=${cn}`, ...(exp ? { notValidAfter: `${exp}T00:00:00Z` } : {}), certificateFormat: 'X.509',
          ...(algRefs[0] ? { subjectPublicKeyRef: algRefs[0] } : {}),
        } },
      }), f, f.tier);
    } else if (/key$/.test(f.kind)) {
      const fp = (f.note.match(/SHA256:[A-Za-z0-9+/]+/) || [])[0] || `${f.file}:${f.line}`;
      const ref = `crypto/key/${slug(fp)}`;
      const priv = f.kind === 'private-key';
      add(ref, () => ({
        type: 'cryptographic-asset', 'bom-ref': ref, name: `${priv ? 'private' : 'public'} key ${fp}`,
        cryptoProperties: { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: {
          type: priv ? 'private-key' : 'public-key', ...(algRefs[0] ? { algorithmRef: algRefs[0] } : {}),
          ...(algs[0] && algs[0].size ? { size: algs[0].size } : {}), ...(priv && exposed.has(f.file) ? { state: 'compromised' } : {}),
        } },
      }), f, f.tier);
    } else if (['tls-config', 'tls-default', 'tls-handshake', 'ssh-config'].includes(f.kind)) {
      const proto = f.kind === 'ssh-config' ? 'ssh' : 'tls';
      const ref = `crypto/protocol/${proto}`;
      add(ref, () => ({ type: 'cryptographic-asset', 'bom-ref': ref, name: proto.toUpperCase(), cryptoProperties: { assetType: 'protocol', protocolProperties: { type: proto } } }), f, f.tier);
    }
  }
  const components = [...comps.values()].map(({ c, occ: o, tiers }) => ({
    ...c, evidence: { occurrences: o },
    properties: [{ name: 'crypto-inventory:tier', value: worst(tiers) }, { name: 'crypto-inventory:occurrences', value: String(tiers.length) }],
  }));
  return JSON.stringify({
    bomFormat: 'CycloneDX', specVersion: '1.6', serialNumber: `urn:uuid:${randomUUID()}`, version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: { components: [{ type: 'application', name: 'crypto-inventory', version: VERSION, externalReferences: [{ type: 'website', url: HOME }] }] },
      component: { type: 'application', 'bom-ref': 'scanned-root', name: basename(String(result.root).replace(/\/+$/, '')) || 'root' },
    },
    components,
  }, null, 2) + '\n';
}
