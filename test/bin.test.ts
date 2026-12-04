import { describe, it, expect } from 'vitest';
import { spawn, spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

const BIN = join(dirname(import.meta.dirname), 'bin', 'agledger-verify.mjs');

// The bin against a stub runCli, so the test holds the bin's own output
// handling whatever dist/ holds.
function stubbedBin(dir: string, stdout: string, exitCode: number): string {
  mkdirSync(join(dir, 'bin'));
  mkdirSync(join(dir, 'dist'));
  copyFileSync(BIN, join(dir, 'bin', 'agledger-verify.mjs'));
  writeFileSync(join(dir, 'package.json'), '{"type":"module"}\n');
  writeFileSync(
    join(dir, 'dist', 'cli.js'),
    `export function runCli() { return { exitCode: ${exitCode}, stdout: ${JSON.stringify(stdout)}, stderr: '' }; }\n`,
  );
  return join(dir, 'bin', 'agledger-verify.mjs');
}

function runStubbed(stdout: string, exitCode: number): { out: string; status: number | null } {
  const dir = mkdtempSync(join(tmpdir(), 'verify-bin-'));
  try {
    // spawnSync reads stdout through a pipe, as `agledger-verify ... | jq` does.
    const r = spawnSync(process.execPath, [stubbedBin(dir, stdout, exitCode)], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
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

  it('exits quietly with its exit code when the reader closes the pipe early, as `| head` does', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'verify-bin-'));
    try {
      const bin = stubbedBin(dir, 'x'.repeat(4 * 1024 * 1024) + '\n', 3);
      const child = spawn(process.execPath, [bin], { stdio: ['ignore', 'pipe', 'pipe'] });
      let stderr = '';
      child.stderr.on('data', (chunk: Buffer) => { stderr += chunk.toString(); });
      // Read one chunk, then close the read end with most of the report unwritten.
      child.stdout.once('data', () => child.stdout.destroy());
      const status = await new Promise<number | null>((resolve) => child.on('close', (code) => resolve(code)));
      expect(stderr).toBe('');
      expect(status).toBe(3);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
