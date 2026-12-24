/**
 * A permit's audit export: the chain result, then who asked for the action,
 * who decided and each use, read off the same entries.
 * `fixtures/permits/redeemed-export.json` is an export a Server served,
 * unmodified. Tests edit copies in a temporary directory, never the file.
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { verifyPermitEvidence, type PermitEvidence, type RecordAuditExportInput } from '@agledger/verify-core';
import { EXIT_OK, EXIT_VERIFICATION_FAILED, permitLines, runCli } from '../src/cli.js';

const FIXTURE = join(import.meta.dirname, 'fixtures', 'permits', 'redeemed-export.json');
const exported = (): RecordAuditExportInput => JSON.parse(readFileSync(FIXTURE, 'utf8')) as RecordAuditExportInput;
const tmp = mkdtempSync(join(tmpdir(), 'verify-permit-'));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));
const saved = (name: string, value: unknown): string => {
  const file = join(tmp, name);
  writeFileSync(file, JSON.stringify(value));
  return file;
};

describe('a permit export', () => {
  it('reports the permit beside the chain result', () => {
    const r = runCli([FIXTURE, '--report-format', 'json']);
    expect(r.exitCode).toBe(EXIT_OK);
    const report = JSON.parse(r.stdout) as { valid: boolean; permit: Omit<PermitEvidence, 'chain'> };
    expect(report.valid).toBe(true);
    expect(report.permit).toMatchObject({
      overall: 'consistent',
      status: 'REDEEMED',
      requestedBy: { subject: 'user:alice@example.com' },
      decision: { outcome: 'approved', redemptionsAllowed: 1 },
    });
    expect(report.permit.redemptions).toHaveLength(1);
    expect(report.permit.checks.map((c) => [c.name, c.passed])).toEqual([
      ['chain_intact', true],
      ['decider_is_separate', true],
      ['action_digest_consistent', true],
      ['redemptions_within_approval', true],
      ['redemption_numbers_complete', true],
      ['no_redemption_after_end', true],
    ]);
    // The chain result is the report's own top level, once.
    expect(report.permit).not.toHaveProperty('chain');
  });

  it('prints the permit after the chain report', () => {
    const r = runCli([FIXTURE]);
    expect(r.exitCode).toBe(EXIT_OK);
    const permit = verifyPermitEvidence(exported()) as PermitEvidence;
    expect(r.stdout.endsWith(permitLines(permit).join('\n') + '\n')).toBe(true);
    expect(r.stdout).toContain('\nPermit: CONSISTENT, REDEEMED\n');
    expect(r.stdout).toContain(`       Decision: approved ${permit.decision.decidedAt} by agent ${permit.decision.actor?.ownerId}: "ok"\n`);
    expect(r.stdout).toContain('       ok    decider_is_separate: ');
  });

  it('exits 1 and reports the permit inconsistent when the export was changed', () => {
    const changed = exported();
    const use = changed.entries.at(-1) as { payload: Record<string, unknown> };
    use.payload = { ...use.payload, redemptionNumber: 2 };
    const r = runCli([saved('changed.json', changed), '--report-format', 'json']);
    expect(r.exitCode).toBe(EXIT_VERIFICATION_FAILED);
    const report = JSON.parse(r.stdout) as { permit: Omit<PermitEvidence, 'chain'> };
    expect(report.permit.overall).toBe('inconsistent');
    expect(report.permit.checks.find((c) => c.name === 'chain_intact')?.passed).toBe(false);
  });

  it('marks a failed check, a revocation and an actor signed in through an IdP on behalf of someone', () => {
    const permit = verifyPermitEvidence(exported()) as PermitEvidence;
    const actor = { keyId: null, role: 'admin', ownerId: 'org-1', oidcIss: 'https://idp.example.com', oidcSub: 'carol', onBehalfOf: { iss: 'https://idp.example.com', sub: 'dave' } };
    const lines = permitLines({
      ...permit,
      overall: 'inconsistent',
      status: 'REVOKED',
      decision: { ...permit.decision, outcome: 'none', actor: null, decidedAt: null, statement: null },
      redemptions: [],
      revocation: { revokedAt: '2026-12-24T20:00:00.000Z', actor, reason: 'No longer needed' },
      checks: permit.checks.map((c, i) => (i === 1 ? { ...c, passed: false } : c)),
    });
    expect(lines[1]).toBe('Permit: INCONSISTENT, REVOKED');
    expect(lines).toContain('       Decision: none');
    expect(lines).toContain('       Revoked: 2026-12-24T20:00:00.000Z by carol (https://idp.example.com), on behalf of dave (https://idp.example.com): "No longer needed"');
    expect(lines.filter((l) => l.startsWith('       FAIL  '))).toHaveLength(1);
  });
});
