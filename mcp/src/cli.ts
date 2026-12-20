#!/usr/bin/env node
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { createListLoader } from './lists.js';
import { createEudiTrustServer } from './server.js';
import { VERSION } from './version.js';

const HELP = `eudi-trust-mcp ${VERSION}

An MCP server that checks certificates against the EU trusted lists.
It speaks MCP over stdio; add it to your MCP client as:

  npx -y eudi-trust-mcp

The EU lists are downloaded and verified when it starts (about 20 seconds),
then kept in memory and refreshed when they are due for an update.

Docs: https://eudi-trust.vercel.app/docs`;

const arg = process.argv[2];
if (arg === '--help' || arg === '-h') {
  console.log(HELP);
} else if (arg === '--version' || arg === '-v') {
  console.log(VERSION);
} else {
  // stdout carries the protocol; anything for people goes to stderr.
  const loader = createListLoader();
  loader.warm();
  serveStdio(() => createEudiTrustServer({ getLists: loader.get }), {
    onerror: (error) => console.error(`eudi-trust-mcp: ${error.message}`),
  });
}
