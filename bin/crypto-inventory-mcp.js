#!/usr/bin/env node
// crypto-inventory: ignore-file
// MCP server (stdio) for crypto-inventory. Add to an MCP client as:
//   { "command": "node", "args": ["/path/to/crypto-inventory/bin/crypto-inventory-mcp.js"] }
import { serve } from '../src/mcp.js';
serve();
