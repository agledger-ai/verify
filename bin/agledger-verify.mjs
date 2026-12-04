#!/usr/bin/env node
import { runCli } from '../dist/cli.js';

const result = runCli(process.argv.slice(2));
if (result.stdout) process.stdout.write(result.stdout);
if (result.stderr) process.stderr.write(result.stderr);
// Set the code and let Node exit once stdout drains. process.exit() here cut a
// report written to a pipe at the pipe's buffer, so `| jq` got broken JSON.
process.exitCode = result.exitCode;
