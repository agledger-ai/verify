import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

const BIN = join(dirname(import.meta.dirname), 'bin', 'agledger-verify.mjs');

// The bin against a stub runCli, so the test holds the bin's own output
// handling whatever dist/ holds.
function runStubbed(stdout: string, exitCode: number): { out: string; status: number | null } {
  const dir = mkdtempSync(join(tmpdir(), 'verify-bin-'));
  try {
    mkdirSync(join(dir, 'bin'));
    mkdirSync(join(dir, 'dist'));
    copyFileSync(BIN, join(dir, 'bin', 'agledger-verify.mjs'));
    writeFileSync(join(dir, 'package.json'), '{"type":"module"}\n');
    writeFileSync(
      join(dir, 'dist', 'cli.js'),
      `export function runCli() { return { exitCode: ${exitCode}, stdout: ${JSON.stringify(stdout)}, stderr: '' }; }\n`,
    );
    // spawnSync reads stdout through a pipe, as `agledger-verify ... | jq` does.
    const r = spawnSync(process.execPath, [join(dir, 'bin', 'agledger-verify.mjs')], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
    return { out: r.stdout, status: r.status };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe('agledger-verify bin', () => {
  it('writes a report larger than a pipe buffer in full, with its exit code', () => {
    const report = JSON.stringify({ verdict: 'failed', rows: 'x'.repeat(1024 * 1024) }) + '\n';
    const { out, status } = runStubbed(report, 1);
    expect(out.length).toBe(report.length);
    expect(JSON.parse(out).verdict).toBe('failed');
    expect(status).toBe(1);
  });
});
