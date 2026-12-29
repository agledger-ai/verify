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
import { EXIT_NOT_ANCHORED, EXIT_OK, EXIT_VERIFICATION_FAILED, permitLines, runCli } from '../src/cli.js';

const FIXTURE = join(import.meta.dirname, 'fixtures', 'permits', 'redeemed-export.json');
// The same permit with an approval that allows no use, every entry signed again under a key the export's
// `anchoredFrom` pins: the chain verifies and the permit does not hold.
const OVER_REDEEMED = join(import.meta.dirname, 'fixtures', 'permits', 'over-redeemed-resigned-export.json');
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
      lastEntryStatus: 'REDEEMED',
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
    expect(r.stdout).toContain('\nPermit: CONSISTENT, REDEEMED at the last entry this export holds (entry 3); a later entry is not ruled out\n');
    expect(r.stdout).toContain(`       Decision: approved ${permit.decision.decidedAt} by agent ${permit.decision.actor?.ownerId}: "ok"\n`);
    expect(r.stdout).toContain('       ok    decider_is_separate: ');
  });

  it('reads FAIL, not PASS, when a check fails on a chain that verifies under the pinned key', () => {
    const pin = (JSON.parse(readFileSync(OVER_REDEEMED, 'utf8')) as RecordAuditExportInput).exportMetadata.anchoredFrom as string;
    const json = runCli([OVER_REDEEMED, '--trust-anchor', pin, '--report-format', 'json']);
    expect(json.exitCode).toBe(EXIT_VERIFICATION_FAILED);
    expect(JSON.parse(json.stdout)).toMatchObject({ verdict: 'failed', valid: false, keyTrust: { status: 'walked' }, permit: { overall: 'inconsistent', failedChecks: ['redemption_numbers_complete'] } });
    const r = runCli([OVER_REDEEMED, '--trust-anchor', pin]);
    expect(r.exitCode).toBe(EXIT_VERIFICATION_FAILED);
    expect(r.stdout.startsWith('[FAIL] ')).toBe(true);
    expect(r.stdout).not.toContain('[PASS]');
    expect(r.stdout).toContain('What the entries say about the permit does not hold: redemption_numbers_complete failed.');
    expect(r.stdout).toContain('\nPermit: INCONSISTENT');
  });

  it('exits 3 on an honest permit under a pin that is not its Server\'s, as on any export', () => {
    const pin = `sha256:${'0'.repeat(64)}`;
    const json = runCli([FIXTURE, '--trust-anchor', pin, '--report-format', 'json']);
    expect(json.exitCode).toBe(EXIT_NOT_ANCHORED);
    const report = JSON.parse(json.stdout) as { verdict: string; permit: Omit<PermitEvidence, 'chain'> };
    expect(report.verdict).toBe('unanchored');
    expect(report.permit).toMatchObject({ overall: 'unproven', failedChecks: [] });
    const r = runCli([FIXTURE, '--trust-anchor', pin]);
    expect(r.exitCode).toBe(EXIT_NOT_ANCHORED);
    expect(r.stdout.startsWith('[NOT ANCHORED] ')).toBe(true);
    expect(r.stdout).toContain('\nPermit: NOT PROVEN, ');
    expect(r.stdout).toContain('       ?     chain_intact: ');
    expect(r.stdout).not.toContain('FAIL  chain_intact');
  });

  it('gives no standing status from an export nothing holds the end of', () => {
    const cut = exported();
    cut.entries.splice(2);
    cut.exportMetadata.totalEntries = 2;
    delete (cut.exportMetadata as Record<string, unknown>)['checkpointEvidence'];
    const file = saved('cut.json', cut);
    const r = runCli([file]);
    expect(r.exitCode).toBe(EXIT_OK);
    expect(r.stdout).toContain('\nPermit: CONSISTENT, APPROVED at the last entry this export holds (entry 2); a later entry is not ruled out\n');
    expect(r.stdout).toContain('a checkpoint shows the chain was at least that long, not that it ends there. Verify with --expected-entry-count set to the number of entries the Server reports');
    expect(r.stdout).not.toContain('was not denied, revoked or expired');
    expect((JSON.parse(runCli([file, '--report-format', 'json']).stdout) as { permit: unknown }).permit).toMatchObject({ status: null, lastEntryStatus: 'APPROVED', tail: { pinned: false } });
    // The count the Server reports holds the end: the true count fails the cut export, a matching one gives the status.
    const unmet = runCli([file, '--expected-entry-count', '3', '--report-format', 'json']);
    expect(unmet.exitCode).toBe(EXIT_VERIFICATION_FAILED);
    expect((JSON.parse(unmet.stdout) as { permit: unknown }).permit).toMatchObject({ status: null, lastEntryStatus: 'APPROVED', tail: { pinned: false, by: null } });
    expect(runCli([file, '--expected-entry-count', '3']).stdout).not.toContain('was not denied, revoked or expired');
    const held = runCli([file, '--expected-entry-count', '2']);
    expect(held.stdout).toContain('\nPermit: CONSISTENT, APPROVED\n');
    expect(held.stdout).toContain('The permit was not denied, revoked or expired.');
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
      checks: permit.checks.map((c, i) => (i === 1 ? { ...c, passed: false, outcome: 'failed' as const } : c)),
    });
    expect(lines[1]).toBe('Permit: INCONSISTENT, REVOKED');
    expect(lines).toContain('       Decision: none');
    expect(lines).toContain('       Revoked: 2026-12-24T20:00:00.000Z by carol (https://idp.example.com), on behalf of dave (https://idp.example.com): "No longer needed"');
    expect(lines.filter((l) => l.startsWith('       FAIL  '))).toHaveLength(1);
  });
});
