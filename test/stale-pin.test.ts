import { describe, it, expect } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pinPredatesDetail } from '@agledger/verify-core';
import { runCli } from '../src/cli.js';

// See fixtures/stale-pin/README.md: entries under an Ed25519 key that handed
// over to an ML-DSA key, which retired it with a history seal.
const EXPORT = join(import.meta.dirname, 'fixtures', 'stale-pin', 'export.json');
const OLD_PIN = 'sha256:394997957ddc73c9033bfce621529ae39497ee1759abc7a9ecf72557d9ed8226';
const NEW_PIN = 'sha256:4b108c8c25b73d7dcb0c1ac03210f74c61add45be1398ee6323dec1f5b025727';

/** The text as one line, so a sentence the report wraps can be matched whole. */
const flat = (text: string) => text.replaceAll(/\s+/g, ' ');

describe('a pin held since before the Server moved to ML-DSA', () => {
  it('reads NOT ANCHORED, exit 3, with the sentence that says what happened and the findings listed as consequences', () => {
    const r = runCli([EXPORT, '--trust-anchor', OLD_PIN]);
    expect(r.exitCode).toBe(3);
    expect(r.stdout).toMatch(/^\[NOT ANCHORED\] AGLedger offline verification \(audit-export\)/);
    expect(r.stdout).not.toContain('[FAIL]');
    expect(r.stdout).not.toContain('another Server');
    expect(flat(r.stdout)).toContain(pinPredatesDetail([NEW_PIN]));
    expect(r.stdout).toContain(`handed to   : ${NEW_PIN}`);
    expect(r.stdout).toMatch(/findings {4}: 2 \(each follows from the old pin, as the headline says; not evidence of tampering\)/);
    expect(r.stdout).toContain('[KEY_CLOSURE_INVALID]');
    expect(r.stdout).toMatch(/broken at pos \d+: \[KEY_CLOSURE_INVALID\] .*\(follows from the old pin/);
    expect(r.stdout).toContain('confirm it is the Server\'s pin with its operator before pinning it');
  });

  it('the JSON report carries verdict unanchored and keyTrust.successorPins', () => {
    const r = runCli([EXPORT, '--trust-anchor', OLD_PIN, '-f', 'json']);
    expect(r.exitCode).toBe(3);
    const json = JSON.parse(r.stdout) as { verdict: string; valid: boolean; keyTrust: { successorPins: string[]; findings: Array<{ code: string }> } };
    expect(json.verdict).toBe('unanchored');
    expect(json.valid).toBe(false);
    expect(json.keyTrust.successorPins).toEqual([NEW_PIN]);
    expect(json.keyTrust.findings.map((f) => f.code)).toEqual(['KEY_CLOSURE_INVALID', 'KEY_CLOSURE_INVALID']);
  });

  it('with the current pin beside it the export is trusted, exit 0', () => {
    const r = runCli([EXPORT, '--trust-anchor', OLD_PIN, '--trust-anchor', NEW_PIN]);
    expect(r.exitCode).toBe(0);
    expect(r.stdout).toMatch(/^\[PASS\]/);
  });

  it('an altered entry under the old pin still fails, exit 1', () => {
    const dir = mkdtempSync(join(tmpdir(), 'stale-pin-'));
    try {
      const exp = JSON.parse(readFileSync(EXPORT, 'utf8')) as { entries: Array<{ integrity: { payloadHash: string } }> };
      exp.entries[1]!.integrity.payloadHash = 'cc'.repeat(32);
      const altered = join(dir, 'altered.json');
      writeFileSync(altered, JSON.stringify(exp));
      const r = runCli([altered, '--trust-anchor', OLD_PIN]);
      expect(r.exitCode).toBe(1);
      expect(r.stdout).toMatch(/^\[FAIL\]/);
      expect(r.stdout).not.toContain('follows from the old pin');
      expect((JSON.parse(runCli([altered, '--trust-anchor', OLD_PIN, '-f', 'json']).stdout) as { verdict: string }).verdict).toBe('failed');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('--help counts this case under exit 3', () => {
    expect(flat(runCli(['--help']).stdout)).toContain('or the pin is an Ed25519, ES256 or ES384 key from before the Server moved to ML-DSA');
  });
});
