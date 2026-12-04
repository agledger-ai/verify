import { afterEach, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { NODE_FLOOR } from '@agledger/verify-core';
import { EXIT_CANNOT_VERIFY, EXIT_OK, runCli, type CannotVerifyReport } from '../src/cli.js';

const VALID = new URL('../testdata/conformance/export/valid.json', import.meta.url).pathname;
const ALTERED = new URL('../testdata/conformance/export/batched-leaf-mismatch.json', import.meta.url).pathname;

afterEach(() => {
  vi.restoreAllMocks();
});

describe('agledger-verify below the Node.js floor', () => {
  it('declares the floor in package.json', () => {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { engines: { node: string } };
    expect(pkg.engines.node).toBe(`>=${NODE_FLOOR}`);
  });

  it.each(['v24.0.0', 'v24.5.0'])('reaches no verdict on %s, for a genuine and an altered input alike', (version) => {
    vi.spyOn(process, 'version', 'get').mockReturnValue(version);
    for (const target of [VALID, ALTERED]) {
      const text = runCli([target]);
      expect(text.exitCode).toBe(EXIT_CANNOT_VERIFY);
      expect(text.stdout).toBe('');
      expect(text.stderr).toMatch(new RegExp(`^NO VERDICT: This Node\\.js runtime \\(${version.replaceAll('.', '\\.')}\\) does not compute ML-DSA`));
      expect(text.stderr).toContain(`Node.js ${NODE_FLOOR} or later`);
      expect(text.stderr).toContain('Nothing was checked.');

      const json = runCli([target, '--report-format', 'json']);
      expect(json.exitCode).toBe(EXIT_CANNOT_VERIFY);
      const body = JSON.parse(json.stdout) as CannotVerifyReport;
      expect(body.ok).toBe(false);
      expect(body.error).toMatchObject({ kind: 'runtime', nodeVersion: version, floor: NODE_FLOOR });
    }
  });

  it('still answers --help and --version there', () => {
    vi.spyOn(process, 'version', 'get').mockReturnValue('v24.0.0');
    expect(runCli(['--help']).exitCode).toBe(EXIT_OK);
    expect(runCli(['--version']).exitCode).toBe(EXIT_OK);
  });

  it('verifies as usual at the floor', () => {
    vi.spyOn(process, 'version', 'get').mockReturnValue(`v${NODE_FLOOR}`);
    expect(runCli([VALID]).exitCode).toBe(EXIT_OK);
  });
});
