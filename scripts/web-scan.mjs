#!/usr/bin/env node
// crypto-inventory: ignore-file
// Web measurement: for each domain, the certificate chain it serves (P-256 CA keys, which Chrome
// stops trusting on 2027-03-15) and whether it accepts hybrid post-quantum key exchange.
// Usage: node scripts/web-scan.mjs domains.txt out.jsonl [--concurrency 32] [--timeout 6000]
// Each site gets at most 3 TLS handshakes (apex, www. fallback, hybrid-only probe); no HTTP requests.
import { readFileSync, createWriteStream } from 'node:fs';
import { handshake, HYBRID } from '../src/host.js';
import { describeKey } from '../src/detectors/keys.js';

const [, , listFile, outFile, ...rest] = process.argv;
const opt = (n, d) => { const i = rest.indexOf(n); return i >= 0 ? +rest[i + 1] : d; };
const CONC = opt('--concurrency', 32), TIMEOUT = opt('--timeout', 6000);
const domains = readFileSync(listFile, 'utf8').split('\n').map((l) => l.trim().split(',').pop()).filter(Boolean);
const out = createWriteStream(outFile);

const cn = (dn) => ((dn || '').match(/CN=([^\n]+)/) || [])[1] || '';
const org = (dn) => ((dn || '').match(/O=([^\n]+)/) || [])[1] || '';

async function site(rank, domain) {
  let host = domain, r, err;
  for (const h of [domain, `www.${domain}`]) {
    try { r = await handshake(h, 443, { timeout: TIMEOUT }); host = h; break; } catch (e) { err = e; }
  }
  if (!r) return { rank, domain, ok: false, error: String(err && (err.code || err.message)).slice(0, 80) };
  const chain = r.chain.map((c, i) => {
    const k = describeKey(c.publicKey);
    return { pos: i === 0 ? 'leaf' : c.subject === c.issuer ? 'root' : 'intermediate', cn: cn(c.subject), org: org(c.subject), issuerCn: cn(c.issuer), issuerOrg: org(c.issuer), ca: !!c.ca, alg: k.algorithm, curve: k.curve || null, bits: k.bits || null };
  });
  let pq = null;
  try { await handshake(host, 443, { timeout: TIMEOUT, groups: HYBRID }); pq = true; }
  catch (e) { pq = /set ECDH curve|unsupported|unknown group/i.test(String(e.message)) ? null : false; }
  const p256Ca = chain.filter((c) => c.ca && c.curve === 'P-256').map((c) => `${c.pos}:${c.cn}`);
  return { rank, domain, host, ok: true, authorized: r.authorized, authError: r.authError, protocol: r.protocol, pq, p256Ca, chain };
}

let next = 0, done = 0;
const t0 = Date.now();
async function worker() {
  while (next < domains.length) {
    const i = next++;
    const rec = await site(i + 1, domains[i]).catch((e) => ({ rank: i + 1, domain: domains[i], ok: false, error: String(e.message).slice(0, 80) }));
    out.write(JSON.stringify(rec) + '\n');
    if (++done % 100 === 0) process.stderr.write(`${done}/${domains.length} in ${Math.round((Date.now() - t0) / 1000)}s\n`);
  }
}
process.stderr.write(`node ${process.version}, OpenSSL ${process.versions.openssl}, ${domains.length} domains\n`);
await Promise.all(Array.from({ length: CONC }, worker));
out.end();
