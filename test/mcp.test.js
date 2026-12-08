// crypto-inventory: ignore-file
// MCP server over stdio: handshake, tool list, tool calls, plugin manifests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { readFileSync, existsSync } from 'node:fs';

const BIN = new URL('../bin/crypto-inventory-mcp.js', import.meta.url).pathname;
const ROOT = new URL('../', import.meta.url).pathname;

function client() {
  const p = spawn(process.execPath, [BIN]);
  const rl = createInterface({ input: p.stdout });
  const waiting = new Map(); let id = 0;
  rl.on('line', (l) => { const m = JSON.parse(l); waiting.get(m.id)?.(m); });
  return {
    call: (method, params) => new Promise((r) => { const i = ++id; waiting.set(i, r); p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: i, method, params }) + '\n'); }),
    notify: (method) => p.stdin.write(JSON.stringify({ jsonrpc: '2.0', method }) + '\n'),
    close: () => p.kill(),
  };
}

test('MCP: initialize, tools/list, scan_path, explain, errors', async () => {
  const c = client();
  try {
    const init = await c.call('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
    assert.equal(init.result.serverInfo.name, 'crypto-inventory'); assert.ok(init.result.capabilities.tools);
    c.notify('notifications/initialized');
    const list = await c.call('tools/list', {});
    const names = list.result.tools.map((t) => t.name);
    for (const n of ['scan_path', 'scan_image', 'check_tls_host', 'check_ssh_host', 'check_oidc', 'write_cbom', 'explain']) assert.ok(names.includes(n), n);
    assert.ok(list.result.tools.every((t) => t.inputSchema && t.description));
    const res = await c.call('tools/call', { name: 'scan_path', arguments: { path: ROOT + 'test/misuse-fixtures' } });
    const body = JSON.parse(res.result.content[0].text);
    assert.ok(body.summary.legacy > 0); assert.ok(typeof body.readiness.score === 'number');
    assert.ok(!res.result.content[0].text.includes('super-secret'), 'no secrets in tool output');
    const ex = JSON.parse((await c.call('tools/call', { name: 'explain', arguments: { id: 'jwt-verify-no-algorithms' } })).result.content[0].text);
    assert.equal(ex.cwe, 'CWE-347');
    const bad = await c.call('tools/call', { name: 'scan_path', arguments: { path: '/nonexistent/x' } });
    assert.equal(bad.result.isError, true);
    const unknown = await c.call('nope/nope', {});
    assert.equal(unknown.error.code, -32601);
  } finally { c.close(); }
});

test('plugin manifests are valid and point at the MCP server, skill and command', () => {
  const plugin = JSON.parse(readFileSync(ROOT + '.claude-plugin/plugin.json', 'utf8'));
  const market = JSON.parse(readFileSync(ROOT + '.claude-plugin/marketplace.json', 'utf8'));
  const pkg = JSON.parse(readFileSync(ROOT + 'package.json', 'utf8'));
  assert.equal(plugin.version, pkg.version); assert.equal(market.plugins[0].version, pkg.version);
  assert.match(plugin.mcpServers['crypto-inventory'].args[0], /\$\{CLAUDE_PLUGIN_ROOT\}\/bin\/crypto-inventory-mcp\.js/);
  const skill = readFileSync(ROOT + 'skills/crypto-inventory/SKILL.md', 'utf8');
  assert.match(skill, /^---\nname: crypto-inventory\ndescription: /);
  assert.ok(existsSync(ROOT + 'commands/crypto-scan.md'));
});
