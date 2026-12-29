#!/usr/bin/env node

import { runCli } from "../lib/launcher.mjs";

runCli().catch((err) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`[boxfab-mcp] error: ${message}\n`);
  process.exit(1);
});
