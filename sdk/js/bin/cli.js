#!/usr/bin/env node
// agentavow-trust CLI: is this tool safe to connect?
//
//   npx agentavow-trust scan modelcontextprotocol/servers
//   npx agentavow-trust scan npm:chalk
//   npx agentavow-trust scan https://mcp.deepwiki.com/mcp
//   npx agentavow-trust scan skill:anthropics/skills/skills/pdf
//   npx agentavow-trust scan owner/repo --fail-on do_not_connect   # exit 1 on Do not connect
//   npx agentavow-trust badge you/your-repo                         # README badge line
//
// Exit codes: 0 answer below --fail-on, 1 answer matches --fail-on, 2 could not check,
// 3 still checking (only with --fail-on set). The logic lives in src/cli.js.
import process from 'node:process';
import { main } from '../src/cli.js';

main(process.argv.slice(2)).then(
  (code) => { process.exitCode = code; },
  (e) => { console.error(`agentavow-trust: ${String(e && e.message ? e.message : e)}`); process.exitCode = 2; },
);
