import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { DEFAULT_FILENAMES } from '../src/loader.js';
import {
  EXIT_CANNOT_VERIFY,
  EXIT_OK,
  EXIT_NOT_ANCHORED,
  EXIT_VERIFICATION_FAILED,
  dumpReportWithFlags,
  flagWording,
  formatDumpReportText,
  formatExportReportText,
  parseArgs,
  runCli,
} from '../src/cli.js';
import { verifyDump } from '../src/dump-verifier.js';
import type { VerifyReport } from '../src/types.js';
import { reportKeyTrust, verifyAuditExport, type RecordAuditExportInput, type VerifyExportResult } from '@agledger/verify-core';
import { buildHappyDump, cloneDump, pinOf } from './fixtures.js';

/** Minimal clean export result; tests override only the field under test. */
function exportResult(overrides: Partial<VerifyExportResult> = {}): VerifyExportResult {
  return {
    valid: true,
    totalEntries: 10,
    verifiedEntries: 10,
    entries: [],
    recordId: 'rec-1',
    signatureCoverage: { signed: 10, unsigned: 0, skipped: 0, total: 10 },
    optionalChecks: {
      payload_binding: 'applied',
      oidc_actor: 'applied',
      actor_attribution: 'applied',
      key_temporal: 'applied',
      agent_signature: 'skipped_no_input',
      key_anchoring: 'skipped_no_input',
      federation_wire: 'skipped_no_input',
      evidence_binding: 'skipped_no_input',
      history_seal: 'skipped_no_input',
      entry_count: 'skipped_no_input',
      checkpoint_evidence: 'skipped_no_input',
      receipts: 'skipped_no_input',
      anchors: 'skipped_no_input',
      attestation_bodies: 'skipped_no_input',
    },
    keyProvenance: { supplied: 10, embedded: 0 },
    unsignedProjectionFields: [],
    agentSignatures: { present: 0, verified: 0 },
    federationWire: { present: 0, verified: 0, failed: 0, afterRetirement: 0 },
    evidenceBinding: { present: 0, verified: 0, clientHashed: 0, failed: 0 },
    historySeal: { sealed: 0, unsealed: 0, unsealedKeys: [] },
    entryCount: { expectedEntries: null, statedEntries: null },
    checkpointEvidence: { position: null, state: 'absent' },
    receipts: { present: 0, verified: 0 },
    checkpointCoverage: { applicability: 'skipped_no_input', checked: [] },
    acknowledgedRewinds: { applicability: 'skipped_no_input', present: 0, verified: 0, items: [], linkChecked: false },
    suppliedAcknowledgements: { applicability: 'skipped_no_input', present: 0, verified: 0, items: [], linkChecked: false },
    capped: [],
    anchors: { applicability: 'skipped_no_input', chainKey: 'r', judgedThroughIat: null, verdicts: [], counts: { agree: 0, disagree: 0, accounted: 0, notComparable: 0 }, findings: [], embeddedCheckpoint: null },
    attestations: { applicability: 'skipped_no_input', entries: [], otherRecords: [] },
    keyTrust: reportKeyTrust(new Map(), null, null),
    ...overrides,
  };
}

describe('agent-signature counts on a failed run', () => {
  it('says the counts cover the entries that passed every other check, not that the chain carries none', () => {
    const failed = formatExportReportText(exportResult({ valid: false }));
    expect(failed).toContain('present=0 verified=0, counted on the entries that passed every other check (none among them)');
    expect(failed).not.toContain('none on the chain');
    expect(formatExportReportText(exportResult())).toContain('present=0 verified=0 (none on the chain)');
    const { dump } = buildHappyDump();
    const tampered = cloneDump(dump);
    tampered.vaultEntries[0]!.payload = { tampered: true };
    const report = verifyDump(tampered);
    expect(report.vault.failureCount).toBeGreaterThan(0);
    expect(formatDumpReportText(report)).toContain('counted on the entries that passed every other check');
  });
});

describe('peer-message counts', () => {
  const fw = (present: number, verified: number, failed: number, valid = failed === 0, afterRetirement = 0) =>
    exportResult({ valid, federationWire: { present, verified, failed, afterRetirement }, optionalChecks: { ...exportResult().optionalChecks, federation_wire: 'applied' } });

  it('names the messages signed under a key the peer had retired, and what puts them in order', () => {
    const text = formatExportReportText(fw(3, 3, 0, true, 2), { federationKeysSupplied: true });
    expect(text).toContain('present=3 verified=3 failed=0 after-retirement=2');
    expect(text).toContain('2 signed by the peer under a key it had already retired: accepted because --allow-after-retirement was given');
  });

  it('says a key that did not match failed, not that its hub had no key', () => {
    const text = formatExportReportText(fw(5, 0, 5), { federationKeysSupplied: true });
    expect(text).toContain('present=5 verified=0 failed=5');
    expect(text).toContain('5 failed: see the failures below');
    expect(text).not.toContain('no --federation-key');
  });

  it('separates the failures from the messages a hub with no key sent', () => {
    const text = formatExportReportText(fw(5, 1, 2), { federationKeysSupplied: true });
    expect(text).toContain('2 failed: see the failures below; 2 hashed and matched to its entry, from a hub with no --federation-key');
  });

  it('asks for a key when none was given', () => {
    const text = formatExportReportText(fw(3, 0, 0));
    expect(text).toContain('present=3 verified=0 failed=0 (3 hashed and matched to its entry; the peer signatures were NOT checked');
  });

  it('says every message verified when each did', () => {
    expect(formatExportReportText(fw(2, 2, 0), { federationKeysSupplied: true })).toContain(
      'present=2 verified=2 failed=0 (each hashed, matched to its entry, and signed by the peer key given for its hub)',
    );
  });
});

describe('parseArgs', () => {
  const parsedDefaults = {
    keys: null,
    requireKeyId: null,
    requireSuppliedKeys: false,
    agentKeys: null,
    trustAnchors: [],
    distrustedKeys: [],
    federationKeys: [],
    federationKeyHistories: [],
    allowAfterRetirement: false,
    expectedEntryCount: null,
    anchorDocs: [],
    asOf: null,
    acknowledgements: [],
    listAnchors: false,
    complianceRecords: [],
    checkpoints: [],
    proof: null,
    leaf: null,
    cosignKeys: [],
    requireCosignature: false,
  };

  it('captures target and defaults to text report format', () => {
    expect(parseArgs(['/tmp/dump'])).toEqual({
      target: '/tmp/dump',
      targets: ['/tmp/dump'],
      reportFormat: 'text',
      showHelp: false,
      showVersion: false,
      ...parsedDefaults,
    });
  });

  it('accepts --report-format json', () => {
    expect(parseArgs(['/tmp/dump', '--report-format', 'json'])).toEqual({
      target: '/tmp/dump',
      targets: ['/tmp/dump'],
      reportFormat: 'json',
      showHelp: false,
      showVersion: false,
      ...parsedDefaults,
    });
  });

  it('accepts --report-format=json', () => {
    expect(parseArgs(['/tmp/dump', '--report-format=json'])).toEqual({
      target: '/tmp/dump',
      targets: ['/tmp/dump'],
      reportFormat: 'json',
      showHelp: false,
      showVersion: false,
      ...parsedDefaults,
    });
  });

  it('rejects an unknown flag', () => {
    expect(() => parseArgs(['--bogus'])).toThrow(/Unknown flag/);
  });

  it('collects every positional target: several name the page files of one export walk', () => {
    expect(parseArgs(['/a', '--report-format', 'json', '/b'])).toMatchObject({ target: '/a', targets: ['/a', '/b'] });
  });

  it('rejects an unknown report format', () => {
    expect(() => parseArgs(['/tmp/dump', '--report-format', 'yaml'])).toThrow(/--report-format must be/);
  });

  it('captures the key-policy flags', () => {
    expect(
      parseArgs(['export.json', '--keys', 'keys.json', '--require-key-id=abc', '--require-supplied-keys']),
    ).toEqual({
      ...parsedDefaults,
      target: 'export.json',
      targets: ['export.json'],
      reportFormat: 'text',
      showHelp: false,
      showVersion: false,
      keys: 'keys.json',
      requireKeyId: 'abc',
      requireSuppliedKeys: true,
    });
  });

  it('collects every --trust-anchor and --distrusted-key, in either form', () => {
    const a = `sha256:${'a'.repeat(64)}`;
    const b = `sha256:${'b'.repeat(64)}`;
    expect(parseArgs(['/d', '--trust-anchor', a, `--trust-anchor=${b}`, '--distrusted-key', `${b}@2026-09-01T00:00:00Z`, `--distrusted-key=${a}`])).toMatchObject({
      trustAnchors: [a, b],
      distrustedKeys: [`${b}@2026-09-01T00:00:00Z`, a],
    });
    expect(() => parseArgs(['/d', '--trust-anchor'])).toThrow(/--trust-anchor requires a value/);
  });

  it('names the renamed --distrusted-keys flag', () => {
    for (const argv of [['/d', '--distrusted-keys', 'x'], ['/d', '--distrusted-keys=x']]) {
      expect(() => parseArgs(argv)).toThrow(
        '--distrusted-keys is now --distrusted-key, given once per key: --distrusted-key sha256:<hex>[@<RFC 3339 instant>].',
      );
    }
  });

  it('names the renamed --require-out-of-band-keys flag', () => {
    expect(() => parseArgs(['e.json', '--require-out-of-band-keys'])).toThrow(/--require-supplied-keys/);
  });

  it('rejects --keys without a value', () => {
    expect(() => parseArgs(['export.json', '--keys'])).toThrow(/--keys requires a value/);
    expect(() => parseArgs(['export.json', '--keys', '--require-supplied-keys'])).toThrow(/--keys requires a value/);
  });
});

describe('formatDumpReportText', () => {
  it('renders a PASS header for a clean dump pinned on its key', () => {
    const { dump, key } = buildHappyDump();
    const text = formatDumpReportText(verifyDump(dump, { trustAnchors: [pinOf(key)] }));
    expect(text).toMatch(/^\[PASS\]/);
    expect(text).toContain(`walked from ${pinOf(key)}`);
    expect(text).toContain('audit_vault chain');
    expect(text).toContain('org_admin_reads chain');
  });

  it('never renders a trusted PASS for a clean dump verified without a pin', () => {
    const { dump } = buildHappyDump();
    const text = formatDumpReportText(verifyDump(dump));
    expect(text).toMatch(/^\[VERIFIED, NOT ANCHORED\]/);
    expect(text).not.toContain('[PASS]');
    expect(text).toContain('NOT a trusted verdict');
    expect(text).toContain('Ask the operator');
    expect(text).toContain('status      : NOT RUN');
  });

  it('renders a FAIL header and lists failure codes', () => {
    const { dump } = buildHappyDump();
    const tampered = cloneDump(dump);
    tampered.vaultEntries[1]!.payload_hash = 'ff'.repeat(32);
    const text = formatDumpReportText(verifyDump(tampered));
    expect(text).toMatch(/^\[FAIL\]/);
    expect(text).toContain('CHAIN_HASH_MISMATCH');
  });
});

describe('formatExportReportText: what the entry count was held to', () => {
  const line = (text: string) => text.split('\n').find((l) => l.includes('entry count'));
  it('holds the count to a signed checkpoint only, and calls a stated count unsigned', () => {
    const signed = { position: 7, state: 'verified' } as const;
    expect(line(formatExportReportText(exportResult({ totalEntries: 9, entryCount: { expectedEntries: 7, statedEntries: 9 }, checkpointEvidence: signed }))))
      .toContain('at least 7, held by the signed checkpoint at position 7; 2 here newer than it. A checkpoint is a floor');
    expect(line(formatExportReportText(exportResult({ valid: false, totalEntries: 4, entryCount: { expectedEntries: 7, statedEntries: 7 }, checkpointEvidence: signed }))))
      .toContain('4 where the signed checkpoint at position 7 anchors 7');
    // No checkpoint embedded: expectedEntries is the export's own word.
    expect(line(formatExportReportText(exportResult({ totalEntries: 7, entryCount: { expectedEntries: 7, statedEntries: 7 } }))))
      .toContain('7; the export states expectedEntries 7, unsigned: no signed checkpoint here holds the count');
    expect(line(formatExportReportText(exportResult({ valid: false, totalEntries: 4, entryCount: { expectedEntries: 7, statedEntries: 7 } }))))
      .toContain('4 where the export states expectedEntries 7, unsigned');
    expect(line(formatExportReportText(exportResult({ totalEntries: 9, entryCount: { expectedEntries: null, statedEntries: 9 } }))))
      .toContain('9, as the export states, unsigned; it names no checkpoint for this record yet');
    expect(line(formatExportReportText(exportResult())))
      .toContain("the file's own");
    expect(line(formatExportReportText(exportResult({ valid: false, totalEntries: 6, entryCount: { expectedEntries: null, statedEntries: 9 } }))))
      .toContain('6 where the export states 9');
  });
});

describe('formatExportReportText: unsigned-projection note', () => {
  it('warns that a PASS does not vouch for unsigned display projections', () => {
    const text = formatExportReportText(
      exportResult({ unsignedProjectionFields: ['actorDisplayName', 'actorOwnerType', 'humanReadableLabel'] }),
    );
    expect(text).toMatch(/^\[VERIFIED, NOT ANCHORED\]/);
    expect(text).toContain('note');
    expect(text).toContain('actorDisplayName');
    expect(text).toContain('NOT signature-covered');
    expect(text).toContain('actorOwnerId'); // points at the signed identity
  });

  it('does not call inlined evidence a display projection, and points at the check that binds it', () => {
    const text = formatExportReportText(
      exportResult({ unsignedProjectionFields: ['actorDisplayName', 'evidence'] }),
    );
    expect(text).toContain('1 unsigned display projection field(s) (actorDisplayName)');
    expect(text).toMatch(/inlined evidence bodies sit outside the signature and count only as far as each was held to the hash its entry signs/);
    const only = formatExportReportText(exportResult({ unsignedProjectionFields: ['evidence'] }));
    expect(only).not.toContain('display projection');
    expect(only).toContain('inlined evidence bodies');
  });

  it('emits no note when the export carries no unsigned-projection guidance', () => {
    const text = formatExportReportText(exportResult({ unsignedProjectionFields: [] }));
    expect(text).not.toContain('note');
    expect(text).not.toContain('NOT signature-covered');
  });
});

describe('runCli (dump-dir end-to-end)', () => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'agledger-verify-cli-'));
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  function writeDump(dump: ReturnType<typeof buildHappyDump>['dump']): void {
    const map: Record<keyof typeof DEFAULT_FILENAMES, unknown[]> = {
      vaultEntries: dump.vaultEntries,
      vaultCheckpoints: dump.vaultCheckpoints,
      signingKeys: dump.signingKeys,
      keyStatements: dump.keyStatements,
      orgAdminReads: dump.orgAdminReads,
      orgAdminReadsCheckpoints: dump.orgAdminReadsCheckpoints,
    };
    for (const [key, filename] of Object.entries(DEFAULT_FILENAMES) as Array<
      [keyof typeof DEFAULT_FILENAMES, string]
    >) {
      const lines = map[key].map((r) => JSON.stringify(r)).join('\n');
      writeFileSync(join(dir, filename), lines + (lines ? '\n' : ''));
    }
  }

  it('prints help on --help and exits 0', () => {
    const result = runCli(['--help']);
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain('Usage:');
  });

  it('the README synopsis is the --help usage block, and names every option the help lists', () => {
    const help = runCli(['--help']).stdout;
    const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf-8');
    const usage = help.slice(help.indexOf('Usage:\n') + 'Usage:\n'.length, help.indexOf('\n\n', help.indexOf('Usage:')));
    const synopsis = /## CLI\n\n```bash\n([\s\S]*?)\n```/.exec(readme)?.[1];
    const words = (s: string) => s.split(/\s+/).filter(Boolean);
    expect(synopsis).toBeDefined();
    expect(words(synopsis!)).toEqual(words(usage));
    const options = help.slice(help.indexOf('\nOptions:\n'));
    for (const flag of new Set(options.match(/^ {2}--[a-z-]+/gm)!.map((f) => f.trim()))) {
      if (flag === '--help' || flag === '--version') continue;
      expect(synopsis, flag).toContain(flag);
    }
  });

  it('prints its version and verify-core\'s on --version and exits 0', () => {
    const own = (JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf-8')) as { version: string }).version;
    for (const flag of ['--version', '-V']) {
      const result = runCli([flag]);
      expect(result.exitCode).toBe(0);
      expect(result.stdout).toMatch(new RegExp(`^agledger-verify ${own.replaceAll('.', '\\.')} \\(@agledger/verify-core \\d+\\.\\d+\\.\\d+\\)\\n$`));
      expect(result.stderr).toBe('');
    }
  });

  it('exits 2 (could not verify) with a usage message when target is missing', () => {
    const result = runCli([]);
    expect(result.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(result.stderr).toContain('Missing <target>');
  });

  it('lists a key note under key anchoring when an honest rotation off a key distrusted after it is voided', () => {
    const fx = join(import.meta.dirname, 'fixtures', 'distrusted-rotation');
    const { pin, distrust } = JSON.parse(readFileSync(join(fx, 'meta.json'), 'utf-8')) as { pin: string; distrust: string };
    const result = runCli([join(fx, 'export.json'), '--keys', join(fx, 'keys.json'), '--trust-anchor', pin, '--distrusted-key', distrust]);
    expect(result.exitCode).toBe(EXIT_OK);
    expect(result.stdout).toMatch(/note: key [0-9a-f]{16}: a succession by [0-9a-f]{16}, which --distrusted-key distrusts/);
  });

  it('exits 0 on a clean dump directory pinned on its key', () => {
    const { dump, key } = buildHappyDump();
    writeDump(dump);
    const result = runCli([dir, '--trust-anchor', pinOf(key)]);
    expect(result.exitCode).toBe(EXIT_OK);
    expect(result.stdout).toMatch(/^\[PASS\]/);
  });

  it('exits 0 on a clean dump directory with no pin, and says it is not anchored', () => {
    const { dump } = buildHappyDump();
    writeDump(dump);
    const text = runCli([dir]);
    expect(text.exitCode).toBe(EXIT_OK);
    expect(text.stdout).toMatch(/^\[VERIFIED, NOT ANCHORED\]/);
    const json = runCli([dir, '-f', 'json']);
    expect(json.exitCode).toBe(EXIT_OK);
    const parsed = JSON.parse(json.stdout) as { ok: boolean; verdict: string; keyTrust: { status: string; detail: string } };
    expect(parsed).toMatchObject({ ok: true, verdict: 'unanchored', keyTrust: { status: 'no_anchor' } });
    expect(parsed.keyTrust.detail).toMatch(/^No --trust-anchor was given, .* \(sha256:<hex>\) as --trust-anchor\.$/);
  });

  it('exits 3, not the tamper code, when the pin reaches none of the keys that signed an untampered dump', () => {
    const { dump } = buildHappyDump();
    writeDump(dump);
    const result = runCli([dir, '--trust-anchor', `sha256:${'0'.repeat(64)}`]);
    expect(result.exitCode).toBe(EXIT_NOT_ANCHORED);
    expect(result.stdout).toMatch(/^\[NOT ANCHORED\] AGLedger offline verification \(dump\)/);
    for (const code of ['CHAIN_SIGNING_KEY_UNANCHORED', 'CHECKPOINT_KEY_UNANCHORED', 'TENANT_READ_KEY_UNANCHORED']) {
      expect(result.stdout).toContain(`[${code}]`);
    }
    const json = runCli([dir, '--trust-anchor', `sha256:${'0'.repeat(64)}`, '-f', 'json']);
    expect(json.exitCode).toBe(EXIT_NOT_ANCHORED);
    expect(JSON.parse(json.stdout)).toMatchObject({ ok: false, verdict: 'unanchored' });
  });

  it('exits 1 when the pin reaches none of the keys and the dump is tampered with as well', () => {
    const { dump } = buildHappyDump();
    const row = dump.vaultEntries[1]!;
    row.payload_hash = row.payload_hash.replace(/^./, (c) => (c === '0' ? '1' : '0'));
    writeDump(dump);
    expect(runCli([dir]).exitCode).toBe(EXIT_VERIFICATION_FAILED);
    expect(runCli([dir, '--trust-anchor', `sha256:${'0'.repeat(64)}`]).exitCode).toBe(EXIT_VERIFICATION_FAILED);
  });

  // The same inputs, messages and exit codes as the Python agledger-verify and
  // `agledger verify`: each is refused before the target is read.
  const PIN = `sha256:${'a'.repeat(64)}`;
  it.each([
    [['/nonexistent', '--trust-anchor', 'abc'], '--trust-anchor "abc" is not sha256:<64 hex>. Each anchor is the full SHA-256'],
    [['/nonexistent', '--trust-anchor', `${PIN},${PIN}`], `--trust-anchor "${PIN},${PIN}" is not sha256:<64 hex>.`],
    [['/nonexistent', '--trust-anchor', PIN, '--distrusted-key', `${PIN}@2026-02-30T00:00:00Z`], `--distrusted-key "${PIN}@2026-02-30T00:00:00Z" is not sha256:<64 hex>, optionally followed by @<RFC 3339 instant>`],
    [['/nonexistent', '--trust-anchor', PIN, '--distrusted-key', PIN, '--distrusted-key', PIN], `--distrusted-key names ${PIN} twice.`],
    [['/nonexistent', '--distrusted-key', PIN], '--distrusted-key acts only inside the key-statement walk, which runs from --trust-anchor; pass the pin as well.'],
    [['/nonexistent', '--trust-anchor', PIN, '--distrusted-key', PIN], `${PIN} is a --trust-anchor and a --distrusted-key with no instant, which leaves the pin nothing to vouch for. Give the distrust entry the instant the key leaked`],
    [['/nonexistent', '--trust-anchor', PIN, '--distrusted-key', `${PIN}@2026-09-01T00:00:00Z`], 'Cannot read /nonexistent: no such file or directory.'],
    [['/nonexistent', '--trust-anchor', PIN], 'Cannot read /nonexistent: no such file or directory.'],
    [['/nonexistent', '--distrusted-keys', PIN], '--distrusted-keys is now --distrusted-key, given once per key: --distrusted-key sha256:<hex>[@<RFC 3339 instant>].'],
  ])('exits 2 on %j with the shared message', (argv, message) => {
    const text = runCli(argv);
    expect(text.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(text.stderr.startsWith(message)).toBe(true);
    const json = runCli([...argv, '-f', 'json']);
    expect(json.exitCode).toBe(EXIT_CANNOT_VERIFY);
    if (json.stdout) expect((JSON.parse(json.stdout) as { error: { message: string } }).error.message.startsWith(message)).toBe(true);
  });

  it('names every target it cannot read, as agledger verify does', () => {
    const text = runCli(['/nonexistent-1.json', '/nonexistent-2.json']);
    expect(text.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(text.stderr).toBe('Cannot read 2 of the 2 targets, no such file or directory:\n  /nonexistent-1.json\n  /nonexistent-2.json\n');
    const one = runCli([dir, '/nonexistent-2.json']);
    expect(one.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(one.stderr).toBe('Cannot read /nonexistent-2.json: no such file or directory.\n');
  });

  it('exits 1 on a tampered dump and lists the failure code', () => {
    const { dump } = buildHappyDump();
    const tampered = cloneDump(dump);
    const target = tampered.vaultEntries[1]!;
    const buf = Buffer.from(target.cose_sign1, 'base64');
    buf[buf.length - 1] = (buf.at(-1)! ^ 0xff) & 0xff;
    target.cose_sign1 = buf.toString('base64');
    target.payload_hash = createHash('sha256').update(buf).digest('hex');
    writeDump(tampered);
    const result = runCli([dir]);
    expect(result.exitCode).toBe(1);
    expect(result.stdout).toContain('CHAIN_SIGNATURE_INVALID');
  });

  it('--report-format=json emits a single parseable JSON object with ok:false on failure', () => {
    const { dump } = buildHappyDump();
    const tampered = cloneDump(dump);
    tampered.orgAdminReadsCheckpoints[0]!.root_hash = 'aa'.repeat(32);
    writeDump(tampered);
    const result = runCli([dir, '--report-format=json']);
    expect(result.exitCode).toBe(1);
    const parsed = JSON.parse(result.stdout);
    expect(parsed.ok).toBe(false);
    expect(parsed.orgAdminReads.failures.length).toBeGreaterThan(0);
  });
});

describe('runCli key-policy flags (conformance corpus)', () => {
  // Server 3.0.0 output, frozen: the tests pin its Ed25519 vault key and rebuild exports from it.
  const CONFORMANCE = join(import.meta.dirname, 'fixtures', 'server-3.0.0');
  const keySub = join(CONFORMANCE, 'export', 'key-substitution.json');
  const validExport = join(CONFORMANCE, 'export', 'valid.json');
  const oobKeys = join(CONFORMANCE, 'export', 'keys-oob.json');
  // The corpus vault key, the pin its installer printed.
  const PIN = 'sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e';

  it('an export verified against its own embedded keys is VERIFIED, NOT ANCHORED, never PASS', () => {
    const result = runCli([keySub]);
    expect(result.exitCode).toBe(EXIT_OK);
    expect(result.stdout).toMatch(/^\[VERIFIED, NOT ANCHORED\]/);
    expect(result.stdout).toContain('supplied=0');
    const json = JSON.parse(runCli([keySub, '-f', 'json']).stdout) as { verdict: string; valid: boolean };
    expect(json).toMatchObject({ verdict: 'unanchored', valid: true });
  });

  it('pinned, the key-substitution fixture fails closed on the substituted key', () => {
    const result = runCli([keySub, '--trust-anchor', PIN]);
    expect(result.exitCode).toBe(EXIT_VERIFICATION_FAILED);
    expect(result.stdout).toContain('CHAIN_SIGNING_KEY_UNANCHORED');
  });

  it('--keys + --require-supplied-keys fails the key-substitution fixture closed', () => {
    const result = runCli([keySub, '--keys', oobKeys, '--require-supplied-keys']);
    expect(result.exitCode).toBe(EXIT_VERIFICATION_FAILED);
    expect(result.stdout).toContain('CHAIN_KEY_POLICY_VIOLATION');
    expect(result.stdout).toContain('broken at pos 2');
  });

  it('a clean export pinned on the vault key passes', () => {
    const result = runCli([validExport, '--trust-anchor', PIN]);
    expect(result.exitCode).toBe(EXIT_OK);
    expect(result.stdout).toMatch(/^\[PASS\]/);
    expect(result.stdout).toContain(`walked from ${PIN}`);
  });

  it('a clean export pinned on another Server\'s key exits 3, not the tamper code, and a tampered one still exits 1', () => {
    const other = `sha256:${'ab'.repeat(32)}`;
    const result = runCli([validExport, '--trust-anchor', other]);
    expect(result.exitCode).toBe(EXIT_NOT_ANCHORED);
    expect(result.stdout).toMatch(/^\[NOT ANCHORED\]/);
    const json = runCli([validExport, '--trust-anchor', other, '-f', 'json']);
    expect(json.exitCode).toBe(EXIT_NOT_ANCHORED);
    expect(JSON.parse(json.stdout)).toMatchObject({ verdict: 'unanchored', valid: false, brokenAt: { code: 'CHAIN_SIGNING_KEY_UNANCHORED' } });
    expect(runCli([join(CONFORMANCE, 'export', 'hash-mismatch.json'), '--trust-anchor', other]).exitCode).toBe(EXIT_VERIFICATION_FAILED);
  });

  it('--expected-entry-count fails a tail-truncated export whose own counts were deleted, which otherwise exits 0', () => {
    const exp = JSON.parse(readFileSync(validExport, 'utf8')) as RecordAuditExportInput;
    const full = exp.entries.length;
    exp.entries = exp.entries.slice(0, -1);
    delete exp.exportMetadata.expectedEntries;
    delete exp.exportMetadata.totalEntries;
    // The checkpoint block's coverage fields are as unsigned as the counts.
    const { lastEntryPosition: _l, coveredThroughPosition: _c, coverage: _v, uncoveredFromPosition: _f, uncoveredEntries: _e, ...ev } = exp.exportMetadata.checkpointEvidence ?? {};
    exp.exportMetadata.checkpointEvidence = ev;
    const dir2 = mkdtempSync(join(tmpdir(), 'agledger-verify-count-'));
    const file = join(dir2, 'cut.json');
    writeFileSync(file, JSON.stringify(exp));
    try {
      const plain = runCli([file, '--trust-anchor', PIN]);
      expect(plain.exitCode).toBe(EXIT_OK);
      expect(plain.stdout).toContain('Hold it to a count you took out of band with --expected-entry-count');
      const held = runCli([file, '--trust-anchor', PIN, '--expected-entry-count', String(full)]);
      expect(held.exitCode).toBe(EXIT_VERIFICATION_FAILED);
      expect(held.stdout).toContain('CHAIN_POSITION_GAP');
      expect(held.stdout).toContain(`${full - 1} where --expected-entry-count gives ${full}`);
      const json = JSON.parse(runCli([file, '-f', 'json', `--expected-entry-count=${full}`]).stdout) as VerifyExportResult;
      expect(json.optionalChecks.entry_count).toBe('applied');
      const whole = runCli([validExport, '--trust-anchor', PIN, '--expected-entry-count', String(full)]);
      expect(whole.exitCode).toBe(EXIT_OK);
      expect(whole.stdout).toContain(`held to the ${full} given with --expected-entry-count`);
    } finally {
      rmSync(dir2, { recursive: true, force: true });
    }
  });

  it.each([['-1'], ['1.5'], ['x'], ['']])('--expected-entry-count %j is a usage error, exit 2', (value) => {
    const r = runCli([validExport, `--expected-entry-count=${value}`]);
    expect(r.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(r.stderr + r.stdout).toContain('--expected-entry-count must be a non-negative integer');
  });

  it('--expected-entry-count on a dump directory is refused', () => {
    const d = mkdtempSync(join(tmpdir(), 'agledger-verify-count-'));
    try {
      const r = runCli([d, '--expected-entry-count', '3']);
      expect(r.exitCode).toBe(EXIT_CANNOT_VERIFY);
      expect(r.stderr + r.stdout).toContain('--expected-entry-count applies to /audit-export files and schema-chain walks');
    } finally {
      rmSync(d, { recursive: true, force: true });
    }
  });

  it('--require-key-id rejects a chain signed by another key', () => {
    const result = runCli([validExport, '--keys', oobKeys, '--require-key-id', 'some-other-key']);
    expect(result.exitCode).toBe(1);
    expect(result.stdout).toContain('CHAIN_KEY_POLICY_VIOLATION');
  });

  it('unwraps the raw /v1/verification-keys envelope shape', () => {
    const map = JSON.parse(readFileSync(oobKeys, 'utf-8')) as Record<string, string>;
    const envelope = {
      data: Object.entries(map).map(([keyId, publicKey]) => ({ keyId, publicKey })),
      canonicalization: 'RFC8949-CDE',
    };
    const envPath = join(tmpdir(), `agledger-verify-envelope-${process.pid}.json`);
    writeFileSync(envPath, JSON.stringify(envelope));
    try {
      const result = runCli([validExport, '--keys', envPath, '--require-supplied-keys', '--trust-anchor', PIN]);
      expect(result.exitCode).toBe(EXIT_OK);
    } finally {
      rmSync(envPath, { force: true });
    }
  });

  it('rejects a malformed --keys file with a usage error, not a stack trace', () => {
    const badPath = join(tmpdir(), `agledger-verify-badkeys-${process.pid}.json`);
    writeFileSync(badPath, JSON.stringify([null]));
    try {
      const result = runCli([validExport, '--keys', badPath]);
      expect(result.exitCode).toBe(EXIT_CANNOT_VERIFY);
      expect(result.stderr).toContain('--keys file must be');
    } finally {
      rmSync(badPath, { force: true });
    }
  });

  it('a malformed export with no --keys is refused without blaming a --keys file', () => {
    const doc = JSON.parse(readFileSync(validExport, 'utf-8')) as { exportMetadata: Record<string, unknown> };
    doc.exportMetadata.signingKeyStatements = [];
    const path = join(tmpdir(), `agledger-verify-arraystatements-${process.pid}.json`);
    writeFileSync(path, JSON.stringify(doc));
    try {
      const text = runCli([path, '--trust-anchor', PIN]);
      expect(text.exitCode).toBe(EXIT_CANNOT_VERIFY);
      expect(text.stderr).toContain('signingKeyStatements must be an object keyed by key id.');
      expect(text.stderr).not.toContain('--keys');
      const json = runCli([path, '--trust-anchor', PIN, '-f', 'json']);
      expect(json.exitCode).toBe(EXIT_CANNOT_VERIFY);
      const body = JSON.parse(json.stdout) as { error: { message: string } };
      expect(body.error.message).toContain('signingKeyStatements must be an object keyed by key id.');
      expect(body.error.message).not.toContain('--keys');
      // With a good --keys file the export is still what was refused.
      expect(runCli([path, '--keys', oobKeys, '--trust-anchor', PIN]).stderr).not.toContain('--keys file must be');
    } finally {
      rmSync(path, { force: true });
    }
  });

  it('rejects key-policy flags on a dump directory', () => {
    const result = runCli([CONFORMANCE, '--keys', oobKeys]);
    expect(result.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(result.stderr).toContain('apply to /audit-export files and export walks');
  });
});


/**
 * An unmodified API 2.0 export of a record its first key K signed, taken after
 * the Server retired K with force from its successor F and restarted with
 * VAULT_DISTRUSTED_KEYS=sha256:<K>@<instant>: signingKeyWindows lists K
 * retired at that instant, with distrustedFrom. verify-core reads the field
 * from the export; the CLI reports what it advises with the flag names.
 */
describe('runCli on an export after a dated distrust entry', () => {
  const fixture = join(import.meta.dirname, 'fixtures', 'live-2.0.0', 'export-dated-distrust.json');
  const F = 'sha256:78e7bba47a2dccdb1dbf4f2dc81dc58a5c58735abe480de49d05081d3452aa3a';
  const K = 'sha256:b649db0ec7c5c0fd921c2cb4d40466d91f4d98252dad2f7c0243851167b2d09e';
  const FROM = '2026-10-05T23:03:51.537314Z';
  type Json = VerifyExportResult & { verdict: string };
  const run = (...flags: string[]) => {
    const text = runCli([fixture, '--trust-anchor', F, ...flags]);
    const json = runCli([fixture, '--trust-anchor', F, ...flags, '-f', 'json']);
    expect(json.exitCode).toBe(text.exitCode);
    return { text, json: JSON.parse(json.stdout) as Json };
  };

  it('pinned on F alone, fails CHAIN_KEY_WINDOW_DRIFT naming the --distrusted-key the Server applies', () => {
    const { text, json } = run();
    expect(text.exitCode).toBe(EXIT_VERIFICATION_FAILED);
    expect(json).toMatchObject({ verdict: 'failed', brokenAt: { position: 0, code: 'CHAIN_KEY_WINDOW_DRIFT' } });
    const advice = `this walk was given no distrust entry for it. If the operator confirms it, give --distrusted-key ${K}@${FROM}.`;
    expect(json.keyTrust.findings.map((f) => f.code)).toEqual(['CHAIN_KEY_WINDOW_DRIFT']);
    expect(json.keyTrust.findings[0]!.detail).toContain(advice);
    expect(json.brokenAt!.detail).toContain(advice);
    expect(text.stdout).toContain(`[CHAIN_KEY_WINDOW_DRIFT] key b649db0ec7c5c0fd: retiredAt 2026-10-05T23:03:51.537Z is listed as the Server's distrust cutoff`);
    expect(text.stdout).toContain(advice);
    for (const out of [text.stdout, JSON.stringify(json)]) expect(out).not.toMatch(/distrustedKeys|trustAnchors/);
  });

  it('pinned on F with the entry the listing names, passes with nothing to say', () => {
    const { text, json } = run('--distrusted-key', `${K}@${FROM}`);
    expect(text.exitCode).toBe(EXIT_OK);
    expect(text.stdout).toMatch(/^\[PASS\]/);
    expect(json).toMatchObject({ verdict: 'trusted', valid: true });
    expect(json.keyTrust.findings).toEqual([]);
    expect(json.keyTrust.notes).toEqual([]);
  });

  it('pinned on F with a later instant for K, fails saying the two entries disagree', () => {
    const { text, json } = run('--distrusted-key', `${K}@2026-10-05T23:04:00Z`);
    expect(text.exitCode).toBe(EXIT_VERIFICATION_FAILED);
    expect(json.brokenAt).toMatchObject({ position: 0, code: 'CHAIN_KEY_WINDOW_DRIFT' });
    const disagree = `the distrust entry given for it (from 2026-10-05T23:04:00.000000Z) and the one the listing says the Server applies (VAULT_DISTRUSTED_KEYS, from ${FROM}) disagree.`;
    expect(json.brokenAt!.detail).toContain(disagree);
    expect(text.stdout).toContain(disagree);
  });

  it('pinned on F with an earlier instant for K, passes with a note naming --distrusted-key', () => {
    const { text, json } = run('--distrusted-key', `${K}@2026-10-05T23:03:50Z`);
    expect(text.exitCode).toBe(EXIT_OK);
    expect(json.verdict).toBe('trusted');
    const note = `--distrusted-key gives b649db0ec7c5c0fd the instant 2026-10-05T23:03:50.000000Z, and the listing says the Server distrusts it from ${FROM}`;
    expect(json.keyTrust.notes.map((n) => n.detail.slice(0, note.length))).toEqual([note]);
    expect(text.stdout).toContain(`note: key b649db0ec7c5c0fd: ${note}`);
  });

  it('rewords prose only: a data field that spells an option name passes through as it is', () => {
    const doc = JSON.parse(readFileSync(fixture, 'utf-8')) as RecordAuditExportInput & { verificationGuide?: { unsignedFields?: string[] } };
    doc.verificationGuide = { ...doc.verificationGuide, unsignedFields: ['trustAnchors', 'requireKeyId'] };
    const path = join(tmpdir(), `agledger-verify-datafield-${process.pid}.json`);
    writeFileSync(path, JSON.stringify(doc));
    try {
      const out = runCli([path, '--trust-anchor', F, '-f', 'json']);
      expect(out.exitCode).toBe(EXIT_VERIFICATION_FAILED);
      const json = JSON.parse(out.stdout) as Json;
      expect(json.unsignedProjectionFields).toEqual(['trustAnchors', 'requireKeyId']);
      expect(json.brokenAt!.detail).toContain(`give --distrusted-key ${K}@${FROM}.`);
      expect(json.keyTrust.findings[0]!.detail).toContain(`give --distrusted-key ${K}@${FROM}.`);
    } finally {
      rmSync(path, { force: true });
    }
  });

  it('leaves the library result in verify-core\'s option names', () => {
    const doc = JSON.parse(readFileSync(fixture, 'utf-8')) as RecordAuditExportInput;
    expect(verifyAuditExport(doc, { trustAnchors: [F] }).brokenAt!.detail).toContain(`give distrustedKeys ${K}@${FROM}.`);
  });
});

describe('flagWording', () => {
  it.each([
    ['If the operator confirms it, give distrustedKeys sha256:ab@x.', 'If the operator confirms it, give --distrusted-key sha256:ab@x.'],
    ['distrustedKeys gives k the instant t', '--distrusted-key gives k the instant t'],
    [`if k leaked as well, add sha256:${'c'.repeat(64)} to distrustedKeys too.`, `if k leaked as well, add --distrusted-key sha256:${'c'.repeat(64)} too.`],
    ['k is in distrustedKeys, and this closure still counts', 'k is given as a --distrusted-key, and this closure still counts'],
    ['If k is honest, pin sha256:e in trustAnchors (VAULT_TRUST_ANCHORS on the Server)', 'If k is honest, pin sha256:e with --trust-anchor (VAULT_TRUST_ANCHORS on the Server)'],
    ['No trustAnchors were given, so ... (sha256:<hex>) as trustAnchors.', 'No --trust-anchor was given, so ... (sha256:<hex>) as --trust-anchor.'],
    ['(requireKeyId, or requireSuppliedKeys refusing a key)', '(--require-key-id, or --require-supplied-keys refusing a key)'],
    ['distrustedFrom and VAULT_DISTRUSTED_KEYS stay as they are', 'distrustedFrom and VAULT_DISTRUSTED_KEYS stay as they are'],
  ])('%s', (from, to) => {
    expect(flagWording(from)).toBe(to);
  });
});

describe('dumpReportWithFlags', () => {
  it('rewords failure messages and details, never ids, scopes or codes', () => {
    const keyTrust = reportKeyTrust(new Map(), null, null);
    const report = {
      ok: false,
      verdict: 'failed' as const,
      capped: [{ reason: 'read_time_not_given' as const, detail: 'give it as exportDate' }],
      keyTrust: { ...keyTrust, findings: [{ code: 'KEY_CLOSURE_INVALID' as const, keyId: 'trustAnchors', statementId: 'distrustedKeys', detail: 'give distrustedKeys sha256:ab@x' }] },
      vault: {
        recordCount: 1, entryCount: 1, checkpointCount: 0, checkpointedChainCount: 0, failureCount: 1, accountedCount: 1, accountedCheckpointCount: 1, signedEntries: 0, certKeysFromChain: 0,
        failures: [{ code: 'CHAIN_KEY_EXPIRED' as const, message: 'the instant distrustedKeys gives', scopeId: 'distrustedKeys', signingKeyId: 'trustAnchors' }],
        accounted: [{ code: 'CHAIN_SIGNED_BY_DISTRUSTED_KEY' as const, chain: 'record' as const, recordId: 'distrustedKeys', orgId: 'trustAnchors', scopeId: 'requireKeyId', position: 0, keyId: 'agentKeys', detail: 'which distrustedKeys names' }],
        accountedCheckpoints: [{ code: 'CHAIN_SIGNED_BY_DISTRUSTED_KEY' as const, chain: 'record' as const, recordId: 'distrustedKeys', orgId: 'trustAnchors', scopeId: 'requireKeyId', position: 0, keyId: 'agentKeys', detail: 'which distrustedKeys names' }],
        optionalChecks: {} as VerifyReport['vault']['optionalChecks'],
        agentSignatures: { present: 0, verified: 0 },
        sealedEntries: 0, unsealedEntries: 1, historySealCount: 0,
        unsealedKeys: [{ keyId: 'trustAnchors', detail: 'not sealed; pin it in trustAnchors' }],
        anchors: null,
      },
      orgAdminReads: {
        orgCount: 1, leafCount: 0, checkpointCount: 0, witnessCosignedCheckpoints: [], failureCount: 1, accountedCount: 1,
        failures: [{ code: 'TENANT_READ_KEY_UNANCHORED' as const, message: 'pin it in trustAnchors', scopeId: 'trustAnchors' }],
        accounted: [{ code: 'CHAIN_SIGNED_BY_DISTRUSTED_KEY' as const, orgId: 'trustAnchors', kind: 'leaf' as const, at: 0, keyId: 'agentKeys', detail: 'which distrustedKeys names' }],
      },
    } satisfies VerifyReport;
    const before = JSON.stringify(report);
    const out = dumpReportWithFlags(report);
    expect(JSON.stringify(report)).toBe(before);
    expect(out.keyTrust.detail).toMatch(/^No --trust-anchor was given/);
    expect(out.keyTrust.findings[0]).toEqual({ code: 'KEY_CLOSURE_INVALID', keyId: 'trustAnchors', statementId: 'distrustedKeys', detail: 'give --distrusted-key sha256:ab@x' });
    expect(out.vault.failures[0]).toEqual({ code: 'CHAIN_KEY_EXPIRED', message: 'the instant --distrusted-key gives', scopeId: 'distrustedKeys', signingKeyId: 'trustAnchors' });
    expect(out.vault.accounted[0]).toMatchObject({ recordId: 'distrustedKeys', orgId: 'trustAnchors', scopeId: 'requireKeyId', keyId: 'agentKeys', detail: 'which --distrusted-key names' });
    expect(out.orgAdminReads.failures[0]).toEqual({ code: 'TENANT_READ_KEY_UNANCHORED', message: 'pin it with --trust-anchor', scopeId: 'trustAnchors' });
    expect(out.vault.accountedCheckpoints[0]).toMatchObject({ recordId: 'distrustedKeys', keyId: 'agentKeys', detail: 'which --distrusted-key names' });
    expect(out.vault.unsealedKeys[0]).toEqual({ keyId: 'trustAnchors', detail: 'not sealed; pin it with --trust-anchor' });
    expect(out.orgAdminReads.accounted[0]).toEqual({ code: 'CHAIN_SIGNED_BY_DISTRUSTED_KEY', orgId: 'trustAnchors', kind: 'leaf', at: 0, keyId: 'agentKeys', detail: 'which --distrusted-key names' });
    expect(out.capped[0]).toEqual({ reason: 'read_time_not_given', detail: 'give it with --as-of' });
  });
});

describe('runCli on the HTML audit export (?format=html)', () => {
  // The pages embed Server 3.0.0 exports, so they are held against that frozen corpus.
  const CONFORMANCE = join(import.meta.dirname, 'fixtures', 'server-3.0.0');
  const HTML = join(import.meta.dirname, 'fixtures', 'html-export');
  const oobKeys = join(CONFORMANCE, 'export', 'keys-oob.json');
  const PIN = 'sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e';
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'verify-html-'));
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('verifies the page the Server rendered exactly as the JSON it embeds', () => {
    const html = runCli([join(HTML, 'valid.html'), '--keys', oobKeys, '--trust-anchor', PIN, '-f', 'json']);
    const json = runCli([join(CONFORMANCE, 'export', 'valid.json'), '--keys', oobKeys, '--trust-anchor', PIN, '-f', 'json']);
    expect(html.exitCode).toBe(EXIT_OK);
    expect(html.stdout).toBe(json.stdout);
  });

  it('fails a tampered page as it fails the tampered JSON', () => {
    const result = runCli([join(HTML, 'hash-mismatch.html'), '--keys', oobKeys]);
    expect(result.exitCode).toBe(EXIT_VERIFICATION_FAILED);
    expect(result.stdout).toContain('CHAIN_HASH_MISMATCH');
  });

  it('cannot verify an HTML file with no embedded export, or with two', () => {
    const none = join(dir, 'none.html');
    writeFileSync(none, '<!DOCTYPE html><html><body><p>&lt;script id="agledger-audit-export"&gt;</p></body></html>');
    const noneResult = runCli([none]);
    expect(noneResult.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(noneResult.stderr + noneResult.stdout).toContain('no <script id="agledger-audit-export"> element');

    const page = readFileSync(join(HTML, 'valid.html'), 'utf-8');
    const element = /<script type="application\/json" id="agledger-audit-export">[^\n]*<\/script>/.exec(page)?.[0] ?? '';
    expect(element).not.toBe('');
    const two = join(dir, 'two.html');
    writeFileSync(two, page.replace(element, element + element));
    const twoResult = runCli([two, '-f', 'json']);
    expect(twoResult.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(twoResult.stdout).toContain('2 <script id=\\"agledger-audit-export\\"> elements');
  });
});

describe('JSON reports of a dump and an export', () => {
  it('carry the same keyTrust fields, successorPins included, and uncomputable', () => {
    const corpus = join(import.meta.dirname, '..', 'testdata', 'conformance');
    const pin = ['--trust-anchor', 'sha256:9756bc27d1ff53e5bc57ad07f9f5f021ad8069dc4112b247b37f03ab100f2371'];
    const dump = JSON.parse(runCli([join(corpus, 'dump', 'history-sealed-valid'), ...pin, '-f', 'json']).stdout) as VerifyReport;
    const exp = JSON.parse(runCli([join(corpus, 'export', 'history-sealed-valid.json'), ...pin, '-f', 'json']).stdout) as VerifyExportResult;
    expect(Object.keys(dump.keyTrust).sort()).toEqual(Object.keys(exp.keyTrust).sort());
    expect(dump.keyTrust.successorPins).toEqual(exp.keyTrust.successorPins);
    expect(dump.uncomputable).toEqual({ count: 0, algorithms: [], consequences: [] });
    expect(exp.uncomputable).toEqual({ count: 0, algorithms: [], consequences: [] });
  });
});
