#!/usr/bin/env node
// crypto-inventory: ignore-file
// CLI: node bin/crypto-inventory.js <path> [options]; see HELP.
import { writeFileSync, existsSync, readFileSync } from 'node:fs';
import { scan, exitCodeFor, summarize, DEFAULT_MAX_SIZE } from '../src/scan.js';
import { toSarif, toCbom, makeBaseline, applyBaseline } from '../src/formats.js';
import { toTable, toJSON, toMarkdown } from '../src/report.js';
import { checkHost } from '../src/host.js';
import { toHtml } from '../src/html.js';
import { triage, suggestFixes, DEFAULT_MODEL } from '../src/llm.js';
import { checkSsh } from '../src/ssh.js';
import { checkOidc } from '../src/oidc.js';
import { loadImage } from '../src/image.js';
import { CONTEXTS } from '../src/context.js';
import { severity } from '../src/tiers.js';

const HELP = `crypto-inventory - find where cryptographic algorithms and keys live

Usage: crypto-inventory <path> [options]
       crypto-inventory --host example.com [--host api.example.com:8443] [options]

Options:
  --json            print machine-readable JSON to stdout
  --md <file>       also write a Markdown report to <file>
  --sarif <file>    also write SARIF 2.1.0 (GitHub code scanning); info and pq-* tiers left out
  --html <file>     also write a self-contained HTML report with a readiness score
  --cbom <file>     also write a CycloneDX 1.6 CBOM (cryptographic bill of materials)
  --baseline <file> only findings NOT in this baseline count for the exit code (and are marked "new")
  --write-baseline <file>  save the current findings as a baseline
  --host <host[:port]>  check a live TLS server (repeatable): certificate chain (Chrome distrusts
                    P-256 CA keys from 2027-03-15) and hybrid post-quantum key exchange
  --ca-file <pem>   extra trust anchors for --host (private PKI)
  --ssh <host[:port]>  check a live SSH server's key exchange (repeatable; reads KEXINIT, no login)
  --image <tar|dir>  scan a container image (docker save tar, OCI tar, rootfs tar.gz or extracted dir):
                    files inside plus the TLS runtimes it ships (OpenSSL, Node, Go binaries)
  --oidc <issuer>   check an OpenID provider: advertised signing algorithms and JWKS keys (repeatable)
  --triage          ask an LLM to triage secret-exposure/legacy findings in production code
                    (fixed questions + self-check; code is redacted before sending; needs ANTHROPIC_API_KEY).
                    Findings it marks false-positive no longer fail the build.
  --triage-all      triage every tier, not only secret-exposure/legacy
  --triage-limit <n> at most n findings (default 50)
  --model <id>      model for --triage/--fix-out (default ${DEFAULT_MODEL})
  --fix-out <file>  write validated fixes as a unified diff (rule-based, plus LLM-proposed with
                    ANTHROPIC_API_KEY); each fix is re-scanned and kept only if the finding is gone
  --prod-only       drop findings in test, example, docs and vendor paths
  --test-path <glob>  treat matching paths as tests (repeatable)
  --ignore <glob>   skip matching paths (repeatable; node_modules, .git, dist are always skipped)
  --max-size <n>    skip files larger than n bytes (default ${DEFAULT_MAX_SIZE})
  --no-color        plain table output
  -h, --help        show this help
  -v, --version     show version

Exit codes: 0 ok, 2 secret-exposure or legacy findings present (new ones only, with --baseline), 1 usage error.
`;

function parseArgs(argv) {
  const o = { ignore: [], testPaths: [], hosts: [], ssh: [], oidc: [], images: [], html: null, triage: false, triageAll: false, triageLimit: 50, model: undefined, fixOut: null, caFile: null, json: false, md: null, sarif: null, cbom: null, baseline: null, writeBaseline: null, prodOnly: false, color: process.stdout.isTTY && !process.env.NO_COLOR, path: null, maxSize: DEFAULT_MAX_SIZE };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const val = () => { if (i + 1 >= argv.length) throw new Error(`${a} needs a value`); return argv[++i]; };
    if (a === '-h' || a === '--help') o.help = true;
    else if (a === '-v' || a === '--version') o.version = true;
    else if (a === '--json') o.json = true;
    else if (a === '--md') o.md = val();
    else if (a === '--ignore') o.ignore.push(val());
    else if (a === '--sarif') o.sarif = val();
    else if (a === '--html') o.html = val();
    else if (a === '--triage') o.triage = true;
    else if (a === '--triage-all') { o.triage = true; o.triageAll = true; }
    else if (a === '--triage-limit') o.triageLimit = Number(val());
    else if (a === '--model') o.model = val();
    else if (a === '--fix-out') o.fixOut = val();
    else if (a === '--cbom') o.cbom = val();
    else if (a === '--baseline') o.baseline = val();
    else if (a === '--write-baseline') o.writeBaseline = val();
    else if (a === '--prod-only') o.prodOnly = true;
    else if (a === '--host') o.hosts.push(val());
    else if (a === '--ca-file') o.caFile = val();
    else if (a === '--ssh') o.ssh.push(val());
    else if (a === '--oidc') o.oidc.push(val());
    else if (a === '--image') o.images.push(val());
    else if (a === '--test-path') o.testPaths.push(val());
    else if (a === '--max-size') o.maxSize = Number(val());
    else if (a === '--no-color') o.color = false;
    else if (a.startsWith('-')) throw new Error(`unknown option ${a}`);
    else if (!o.path) o.path = a;
    else throw new Error(`unexpected argument ${a}`);
  }
  return o;
}

async function main() {
  let o;
  try { o = parseArgs(process.argv.slice(2)); } catch (e) { process.stderr.write(`error: ${e.message}\n\n${HELP}`); return 1; }
  if (o.help) { process.stdout.write(HELP); return 0; }
  if (o.version) {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url)));
    process.stdout.write(pkg.version + '\n');
    return 0;
  }
  const live = o.hosts.length + o.ssh.length + o.oidc.length + o.images.length;
  if (!o.path && !live) { process.stderr.write(HELP); return 1; }
  if (o.path && !existsSync(o.path)) { process.stderr.write(`error: ${o.path} does not exist\n`); return 1; }
  const result = o.path
    ? scan(o.path, { ignore: o.ignore, maxSize: o.maxSize, testPaths: o.testPaths, prodOnly: o.prodOnly })
    : { root: [...o.hosts, ...o.ssh, ...o.oidc, ...o.images].join(', '), files: 0, skipped: [], errors: [], findings: [] };
  if (live) {
    const ca = o.caFile ? readFileSync(o.caFile, 'utf8') : undefined;
    for (const h of o.hosts) result.findings.push(...await checkHost(h, { ca }));
    for (const h of o.ssh) result.findings.push(...await checkSsh(h));
    for (const h of o.oidc) result.findings.push(...await checkOidc(h));
    for (const img of o.images) {
      if (!existsSync(img)) { process.stderr.write(`error: image ${img} does not exist\n`); return 1; }
      const im = await loadImage(img, { maxSize: o.maxSize });
      try {
        const r = scan(im.dir, { ignore: o.ignore, maxSize: o.maxSize, testPaths: o.testPaths, prodOnly: o.prodOnly });
        for (const f of r.findings) f.file = `${im.where}:/${f.file}`;
        result.findings.push(...r.findings, ...im.findings);
        result.files += r.files; result.errors.push(...(r.errors || []));
      } finally { im.cleanup(); }
    }
    result.findings.sort((a, b) => severity(a.tier) - severity(b.tier) || a.file.localeCompare(b.file) || a.line - b.line);
    result.summary = summarize(result.findings);
    result.byContext = Object.fromEntries(CONTEXTS.map((c) => [c, result.findings.filter((f) => f.context === c).length]));
  }
  if (o.triage) {
    if (!o.path) { process.stderr.write('error: --triage needs a path to read code from\n'); return 1; }
    if (!process.env.ANTHROPIC_API_KEY) { process.stderr.write('error: --triage needs ANTHROPIC_API_KEY\n'); return 1; }
    const n = await triage(o.path, result.findings, { limit: o.triageLimit, all: o.triageAll, model: o.model });
    process.stderr.write(`triaged ${n} findings\n`);
  }
  if (o.fixOut) {
    if (!o.path) { process.stderr.write('error: --fix-out needs a path\n'); return 1; }
    const patches = await suggestFixes(o.path, result.findings, { useModel: !!process.env.ANTHROPIC_API_KEY, model: o.model });
    writeFileSync(o.fixOut, patches.map((p) => `# ${p.finding} at ${p.file}:${p.line} (${p.by}): ${p.explanation || ''}${p.breaking ? `\n# may break: ${p.breaking}` : ''}\n${p.diff}`).join('\n'));
    process.stderr.write(`${patches.length} validated fixes written to ${o.fixOut}\n`);
  }
  let gate = o.triage ? summarize(result.findings.filter((f) => !f.triage || f.triage.verdict !== 'false-positive')) : result.summary;
  if (o.baseline) {
    if (!existsSync(o.baseline)) { process.stderr.write(`error: baseline ${o.baseline} does not exist\n`); return 1; }
    const fresh = applyBaseline(result.findings, JSON.parse(readFileSync(o.baseline, 'utf8')));
    gate = summarize(o.triage ? fresh.filter((f) => !f.triage || f.triage.verdict !== 'false-positive') : fresh);
    result.newSummary = gate;
  }
  if (o.writeBaseline) writeFileSync(o.writeBaseline, JSON.stringify(makeBaseline(result.findings), null, 2) + '\n');
  if (o.sarif) writeFileSync(o.sarif, toSarif(result));
  if (o.cbom) writeFileSync(o.cbom, toCbom(result));
  if (o.html) writeFileSync(o.html, toHtml(result));
  if (o.md) writeFileSync(o.md, toMarkdown(result));
  process.stdout.write(o.json ? toJSON(result) : toTable(result, { color: o.color }));
  if (o.md && !o.json) process.stdout.write(`Markdown report written to ${o.md}\n`);
  return exitCodeFor(gate);
}

process.exitCode = await main();
