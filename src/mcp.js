// crypto-inventory: ignore-file
// Minimal MCP server over stdio (newline-delimited JSON-RPC 2.0), no dependencies.
// Exposes the scanner as tools so an agent can scan, check live endpoints and explain findings.
// Results never contain key material: the same redaction-by-design as the CLI.
import { createInterface } from 'node:readline';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { scan, summarize } from './scan.js';
import { checkHost } from './host.js';
import { checkSsh } from './ssh.js';
import { checkOidc } from './oidc.js';
import { loadImage } from './image.js';
import { toCbom } from './formats.js';
import { readiness } from './html.js';
import { TIERS, TIER_NOTES, TIER_SOURCES } from './tiers.js';
import { RULES } from './detectors/misuse.js';

const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url))).version;
const PROTOCOL = '2025-06-18';

const slim = (f) => ({ tier: f.tier, kind: f.kind, algorithm: f.algorithm, detail: f.detail, location: `${f.file}${f.line ? ':' + f.line : ''}`, context: f.context, note: f.note, ...(f.source ? { source: f.source } : {}) });
const report = (root, findings, extra = {}) => {
  const order = (f) => TIERS.indexOf(f.tier);
  const sorted = [...findings].sort((a, b) => order(a) - order(b));
  return { root, summary: summarize(findings), readiness: readiness(findings), findings: sorted.slice(0, extra.max || 60).map(slim), truncated: Math.max(0, sorted.length - (extra.max || 60)), ...extra.meta };
};

export const TOOLS = [
  { name: 'scan_path', description: 'Scan a directory or file for cryptography: keys and certificates (never their material), TLS/SSH configs, JWT algorithms, crypto API calls, crypto misuse, Go TLS defaults, dependencies. Returns tier counts, a readiness score and the most severe findings.',
    inputSchema: { type: 'object', properties: { path: { type: 'string' }, prod_only: { type: 'boolean', description: 'drop test/example/docs/vendor findings' }, max_findings: { type: 'number' } }, required: ['path'] },
    run: async ({ path, prod_only, max_findings }) => { if (!existsSync(path)) throw new Error(`${path} does not exist`); const r = scan(path, { prodOnly: !!prod_only }); return report(path, r.findings, { max: max_findings, meta: { files: r.files, suppressed: r.suppressed?.length || 0 } }); } },
  { name: 'check_tls_host', description: 'Live TLS check of host[:port]: the certificate chain it serves (flags CA keys on P-256, which Chrome distrusts from 2027-03-15) and whether it accepts hybrid post-quantum key exchange X25519MLKEM768.',
    inputSchema: { type: 'object', properties: { host: { type: 'string' } }, required: ['host'] },
    run: async ({ host }) => report(host, await checkHost(host)) },
  { name: 'check_ssh_host', description: 'Live SSH check of host[:port]: key exchange and host key algorithms from the server KEXINIT (no login), including hybrid post-quantum kex.',
    inputSchema: { type: 'object', properties: { host: { type: 'string' } }, required: ['host'] },
    run: async ({ host }) => report(host, await checkSsh(host)) },
  { name: 'check_oidc', description: 'Check an OpenID Connect issuer: advertised token signing algorithms and the JWKS key types.',
    inputSchema: { type: 'object', properties: { issuer: { type: 'string' } }, required: ['issuer'] },
    run: async ({ issuer }) => report(issuer, await checkOidc(issuer)) },
  { name: 'scan_image', description: 'Scan a container image (docker save tar, OCI tar, rootfs tar.gz or directory): files inside plus the TLS runtimes it ships (system OpenSSL, Node embedded OpenSSL, Go build info) and whether they default to hybrid post-quantum key exchange.',
    inputSchema: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] },
    run: async ({ path }) => { const im = await loadImage(path); try { const r = scan(im.dir); for (const f of r.findings) f.file = `${im.where}:/${f.file}`; return report(path, [...im.findings, ...r.findings]); } finally { im.cleanup(); } } },
  { name: 'write_cbom', description: 'Scan a path and write a CycloneDX 1.6 CBOM (cryptographic bill of materials) to a file.',
    inputSchema: { type: 'object', properties: { path: { type: 'string' }, out: { type: 'string' } }, required: ['path', 'out'] },
    run: async ({ path, out }) => { const r = scan(path); writeFileSync(out, toCbom(r)); return { written: out, components: JSON.parse(readFileSync(out, 'utf8')).components.length }; } },
  { name: 'explain', description: 'Explain a risk tier or a misuse rule id: what it means, why, the source it comes from and what to do.',
    inputSchema: { type: 'object', properties: { id: { type: 'string', description: 'a tier (e.g. watch-ecc) or a misuse rule id (e.g. jwt-verify-no-algorithms)' } }, required: ['id'] },
    run: async ({ id }) => {
      if (TIERS.includes(id)) return { id, meaning: TIER_NOTES[id], source: TIER_SOURCES[id] };
      const rules = RULES.filter((r) => r.id === id);
      if (rules.length) return { id, cwe: rules[0].cwe, tier: rules[0].tier, meaning: rules[0].note, languages: [...new Set(rules.flatMap((r) => r.langs))], source: rules[0].source };
      return { id, error: 'unknown id', tiers: TIERS, rules: [...new Set(RULES.map((r) => r.id))] };
    } },
];

export async function handle(msg) {
  const { id, method, params } = msg;
  const ok = (result) => ({ jsonrpc: '2.0', id, result });
  if (method === 'initialize') return ok({ protocolVersion: params?.protocolVersion || PROTOCOL, capabilities: { tools: {} }, serverInfo: { name: 'crypto-inventory', version: VERSION } });
  if (method === 'ping') return ok({});
  if (method === 'tools/list') return ok({ tools: TOOLS.map(({ run, ...t }) => t) });
  if (method === 'tools/call') {
    const tool = TOOLS.find((t) => t.name === params?.name);
    if (!tool) return { jsonrpc: '2.0', id, error: { code: -32602, message: `unknown tool ${params?.name}` } };
    try { return ok({ content: [{ type: 'text', text: JSON.stringify(await tool.run(params.arguments || {}), null, 2) }] }); }
    catch (e) { return ok({ content: [{ type: 'text', text: `error: ${e.message}` }], isError: true }); }
  }
  if (id === undefined) return null; // notification
  return { jsonrpc: '2.0', id, error: { code: -32601, message: `method not found: ${method}` } };
}

export function serve(input = process.stdin, output = process.stdout) {
  const rl = createInterface({ input });
  rl.on('line', async (line) => {
    if (!line.trim()) return;
    let msg; try { msg = JSON.parse(line); } catch { output.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } }) + '\n'); return; }
    const res = await handle(msg);
    if (res) output.write(JSON.stringify(res) + '\n');
  });
}
