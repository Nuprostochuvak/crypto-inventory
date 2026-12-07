#!/usr/bin/env node
// crypto-inventory: ignore-file
// CLI: node bin/crypto-inventory.js <path> [--json] [--md report.md] [--ignore <glob>] [--max-size bytes]
import { writeFileSync, existsSync, readFileSync } from 'node:fs';
import { scan, exitCodeFor, DEFAULT_MAX_SIZE } from '../src/scan.js';
import { toTable, toJSON, toMarkdown } from '../src/report.js';

const HELP = `crypto-inventory - find where cryptographic algorithms and keys live

Usage: crypto-inventory <path> [options]

Options:
  --json            print machine-readable JSON to stdout
  --md <file>       also write a Markdown report to <file>
  --ignore <glob>   skip matching paths (repeatable; node_modules, .git, dist are always skipped)
  --max-size <n>    skip files larger than n bytes (default ${DEFAULT_MAX_SIZE})
  --no-color        plain table output
  -h, --help        show this help
  -v, --version     show version

Exit codes: 0 ok, 2 secret-exposure or legacy findings present, 1 usage error.
`;

function parseArgs(argv) {
  const o = { ignore: [], json: false, md: null, color: process.stdout.isTTY && !process.env.NO_COLOR, path: null, maxSize: DEFAULT_MAX_SIZE };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const val = () => { if (i + 1 >= argv.length) throw new Error(`${a} needs a value`); return argv[++i]; };
    if (a === '-h' || a === '--help') o.help = true;
    else if (a === '-v' || a === '--version') o.version = true;
    else if (a === '--json') o.json = true;
    else if (a === '--md') o.md = val();
    else if (a === '--ignore') o.ignore.push(val());
    else if (a === '--max-size') o.maxSize = Number(val());
    else if (a === '--no-color') o.color = false;
    else if (a.startsWith('-')) throw new Error(`unknown option ${a}`);
    else if (!o.path) o.path = a;
    else throw new Error(`unexpected argument ${a}`);
  }
  return o;
}

function main() {
  let o;
  try { o = parseArgs(process.argv.slice(2)); } catch (e) { process.stderr.write(`error: ${e.message}\n\n${HELP}`); return 1; }
  if (o.help) { process.stdout.write(HELP); return 0; }
  if (o.version) {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url)));
    process.stdout.write(pkg.version + '\n');
    return 0;
  }
  if (!o.path) { process.stderr.write(HELP); return 1; }
  if (!existsSync(o.path)) { process.stderr.write(`error: ${o.path} does not exist\n`); return 1; }
  const result = scan(o.path, { ignore: o.ignore, maxSize: o.maxSize });
  if (o.md) writeFileSync(o.md, toMarkdown(result));
  process.stdout.write(o.json ? toJSON(result) : toTable(result, { color: o.color }));
  if (o.md && !o.json) process.stdout.write(`Markdown report written to ${o.md}\n`);
  return exitCodeFor(result.summary);
}

process.exitCode = main();
