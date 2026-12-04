#!/usr/bin/env node
import { runCli } from '../dist/cli.js';

const result = runCli(process.argv.slice(2));
// Set the code and let Node exit once stdout drains. process.exit() here cut a
// report written to a pipe at the pipe's buffer, so `| jq` got broken JSON.
process.exitCode = result.exitCode;
// A reader that stops early (`| head`) closes the pipe: the rest of the report
// has nowhere to go, and the run keeps the exit code it earned.
for (const stream of [process.stdout, process.stderr]) {
  stream.on('error', (err) => {
    if (err.code !== 'EPIPE') throw err;
  });
}
if (result.stdout) process.stdout.write(result.stdout);
if (result.stderr) process.stderr.write(result.stderr);
