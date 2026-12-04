import { readFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadDump } from '../src/loader.js';
import { verifyDump } from '../src/dump-verifier.js';
import { verifyDumpStreaming } from '../src/verify-dir.js';
import { EXIT_CANNOT_VERIFY, EXIT_OK, formatDumpReportText, runCli } from '../src/cli.js';
import {
  ACCOUNTED_ENTRY_CODE,
  algorithmByName,
  runtimeCanCompute,
  spkiSha256,
  verifyAuditExport,
  type RecordAuditExportInput,
  type VerifyExportOptions,
} from '@agledger/verify-core';
import type { Failure, FailureCode, VerifyReport } from '../src/types.js';

/**
 * DUMP- and EXPORT-kind conformance corpus runners, by the rules in the
 * corpus's own SPEC.md ("What a runner does"): a vector is skipped only when
 * this host cannot compute an algorithm its `requiresAlgorithms` names; a pass
 * reports no failure; a fail's first failure carries `failureCode` (at
 * `brokenAt` when given); `expectVerdict`, when present, is the verdict, and
 * absent, a pass given `trustAnchors` reads `trusted`; and
 * `expectSignatureCoverage`, when present, equals the reported counts.
 */

const here = import.meta.dirname;
const CONFORMANCE = join(here, '..', 'testdata', 'conformance');
/** Server 3.0.0 output, frozen: tests written against its keys and shapes read it, never the live corpus. */
const SERVER_3 = join(here, 'fixtures', 'server-3.0.0');

interface VectorOptions {
  keysFile?: string;
  requireKeyId?: string;
  requireSuppliedKeys?: boolean;
  /** `sha256:<hex>` pins the dump's key statements are walked from. */
  trustAnchors?: string[];
  /**
   * A JSON array of agent cert public keys (JWKs). Unmapped, a vector that
   * expects `CHAIN_AGENT_SIGNATURE_INVALID` runs with no agent keys, the check
   * reports `skipped_no_input`, the document passes, and the suite fails on a
   * vector that was never actually exercised.
   */
  agentKeysFile?: string;
  /**
   * `sha256:<hex>`, optionally `@<RFC 3339 instant>`: the operator's
   * distrust entries, as `--distrusted-key` takes them. The dump does not
   * carry them.
   */
  distrustedKeys?: string[];
}

/** What a verifier given the vector's distrust entries lists as accounted for. */
interface ExpectAccountedSpec {
  entries: Array<{ recordId: string; position: number }>;
  checkpoints: Array<{ recordId: string; position: number }>;
  readLog: Array<{ kind: 'leaf' | 'checkpoint'; at: number }>;
}

interface SignatureCoverageSpec {
  signed: number;
  unsigned: number;
  skipped: number;
}

interface VectorSpec {
  file: string;
  kind: 'dump' | 'export';
  expect: 'pass' | 'fail';
  failureCode?: FailureCode;
  brokenAt?: number;
  options?: VectorOptions;
  expectSignatureCoverage?: SignatureCoverageSpec;
  expectAccounted?: ExpectAccountedSpec | null;
  /** The verdict to compare; absent, a pass given trustAnchors reads `trusted`. */
  expectVerdict?: VerifyReport['verdict'];
  /** Every signature algorithm the vector needs. */
  requiresAlgorithms: string[];
  note: string;
}

interface Manifest {
  vectors: VectorSpec[];
}

const manifest = JSON.parse(
  readFileSync(join(CONFORMANCE, 'manifest-dump.json'), 'utf-8'),
) as Manifest;

const dumpVectors = manifest.vectors.filter((v) => v.kind === 'dump');

const exportManifest = JSON.parse(
  readFileSync(join(CONFORMANCE, 'manifest-export.json'), 'utf-8'),
) as Manifest;

const exportVectors = exportManifest.vectors.filter((v) => v.kind === 'export');

/** The algorithms a vector names that this host cannot compute: the one reason to skip it. */
function uncomputable(vector: VectorSpec): string[] {
  return vector.requiresAlgorithms.filter((name) => {
    const algorithm = algorithmByName(name);
    return algorithm === null || !runtimeCanCompute(algorithm);
  });
}

function allFailures(report: VerifyReport): Failure[] {
  return [...report.vault.failures, ...report.orgAdminReads.failures];
}

/**
 * Every code a dump report carries, the key-statement findings included, in
 * the order the report gives them: the vault, then the read log, then the
 * key statements. The first is the dump's first failure.
 */
function allCodes(report: VerifyReport): FailureCode[] {
  return [...allFailures(report).map((f) => f.code), ...report.keyTrust.findings.map((f) => f.code)];
}

/**
 * The pin an operator hands an auditor: the Server's current key, the most
 * recently activated key some statement admits (a planted row has none). The
 * same rule verify-core's own dump runner uses.
 */
function currentPin(dir: string, root = CONFORMANCE): string {
  const d = loadDump(join(root, dir));
  const admitted = new Set(d.keyStatements.filter((st) => st.kind !== 'closure').map((st) => st.subject_key_id));
  const key = d.signingKeys
    .filter((k) => admitted.has(k.key_id))
    .sort((a, b) => Date.parse(b.activated_at ?? '') - Date.parse(a.activated_at ?? ''))[0];
  if (!key) throw new Error(`${dir}: no admitted key`);
  return `sha256:${spkiSha256(key.public_key)}`;
}

// An option the runner does not map runs the vector without it, and a renamed
// key (requireOutOfBandKeys became requireSuppliedKeys) then passes or fails for
// the wrong reason. Fail on any key VectorOptions does not name.
const MAPPED_OPTIONS = new Set(['keysFile', 'requireKeyId', 'requireSuppliedKeys', 'trustAnchors', 'agentKeysFile', 'distrustedKeys']);

const byPosition = (a: { recordId: string; position: number }, b: { recordId: string; position: number }) =>
  a.recordId.localeCompare(b.recordId) || a.position - b.position;
const byAt = (a: { kind: string; at: number }, b: { kind: string; at: number }) => a.at - b.at || a.kind.localeCompare(b.kind);

/** The report's accounted-for artifacts in the manifest's `expectAccounted` form. */
function accountedOf(report: VerifyReport): ExpectAccountedSpec {
  return {
    entries: report.vault.accounted.map((e) => ({ recordId: e.recordId ?? '', position: e.position })).sort(byPosition),
    checkpoints: report.vault.accountedCheckpoints.map((e) => ({ recordId: e.recordId ?? '', position: e.position })).sort(byPosition),
    readLog: report.orgAdminReads.accounted.map((e) => ({ kind: e.kind, at: e.at })).sort(byAt),
  };
}

describe('every manifest option is mapped', () => {
  it('names no option the runner ignores', () => {
    const used = new Set([...dumpVectors, ...exportVectors].flatMap((v) => Object.keys(v.options ?? {})));
    expect([...used].filter((k) => !MAPPED_OPTIONS.has(k))).toEqual([]);
  });

  it('every vector names the algorithms it needs', () => {
    for (const v of [...dumpVectors, ...exportVectors]) expect(Array.isArray(v.requiresAlgorithms) && v.requiresAlgorithms.length > 0, v.file).toBe(true);
  });

  it('a dump vector asks for nothing the dump runner does not compare', () => {
    // A dump report has no export-style coverage counts; a dump vector that
    // named some would pass here without them ever being compared.
    expect(dumpVectors.filter((v) => v.expectSignatureCoverage !== undefined).map((v) => v.file)).toEqual([]);
  });
});

describe('DUMP conformance corpus (manifest-dump.json)', () => {
  it('manifest carries the full required failure-code set', () => {
    const codes = new Set(dumpVectors.map((v) => v.failureCode).filter(Boolean));
    for (const required of [
      'CHAIN_EMPTY',
      'CHECKPOINT_ROW_MISSING',
      'CHECKPOINT_HASH_MISMATCH',
      'CHAIN_PAYLOAD_BINDING_MISMATCH',
      'CHAIN_OIDC_ACTOR_MISMATCH',
      'CHAIN_KEY_EXPIRED',
      'TENANT_CHECKPOINT_ROOT_MISMATCH',
      'TENANT_CHECKPOINT_FORK',
    ] as const) {
      expect(codes.has(required), `missing required vector for ${required}`).toBe(true);
    }
    expect(dumpVectors.some((v) => v.expect === 'pass')).toBe(true);
  });

  // Through the CLI's own entry point, which streams the vault and reads the
  // batch-head and history-seal files beside it.
  for (const vector of dumpVectors) {
    const anchors = vector.options?.trustAnchors;
    const pinned = anchors ? ` pinned on ${anchors.map((a) => a.slice(7, 23)).join(',')}` : '';
    it.skipIf(uncomputable(vector).length > 0)(`${vector.file}${pinned} -> ${vector.expect}${vector.failureCode ? ` (${vector.failureCode})` : ''}`, () => {
      const dumpDir = join(CONFORMANCE, vector.file);
      const distrusted = vector.options?.distrustedKeys;
      const report = verifyDumpStreaming(dumpDir, undefined, {
        ...(anchors ? { trustAnchors: anchors } : {}),
        ...(distrusted ? { distrustedKeys: distrusted } : {}),
      });
      const codes = allCodes(report);

      if (vector.expectVerdict !== undefined) expect(report.verdict).toBe(vector.expectVerdict);

      if (vector.expect === 'pass') {
        expect(codes, 'expected pass').toEqual([]);
        // Without trustAnchors no walk runs, so the most a pass can be is `unanchored`.
        if (vector.expectVerdict === undefined) expect(report.verdict).toBe(anchors ? 'trusted' : 'unanchored');
        if (vector.expectAccounted) {
          const want = vector.expectAccounted;
          expect(accountedOf(report)).toEqual({
            entries: [...want.entries].sort(byPosition),
            checkpoints: [...want.checkpoints].sort(byPosition),
            readLog: [...want.readLog].sort(byAt),
          });
        }
        return;
      }

      expect(report.verdict, `expected fail but verified clean`).toBe('failed');
      expect(codes[0], `expected ${vector.failureCode} first in [${codes.join(', ')}]`).toBe(vector.failureCode);
    });
  }

  it('CLI verifies the valid dump directory: unanchored unpinned, trusted pinned, exit 0 both', () => {
    const dir = join(CONFORMANCE, 'dump', 'valid');
    const unpinned = runCli([dir]);
    expect(unpinned.exitCode).toBe(EXIT_OK);
    expect(unpinned.stdout).toMatch(/^\[VERIFIED, NOT ANCHORED\]/);
    const pinned = runCli([dir, '--trust-anchor', currentPin('dump/valid')]);
    expect(pinned.exitCode).toBe(EXIT_OK);
    expect(pinned.stdout).toMatch(/^\[PASS\]/);
  });

  it('CLI exits nonzero on a failing dump directory and names the code', () => {
    const failing = dumpVectors.find((v) => v.failureCode === 'CHAIN_EMPTY');
    expect(failing).toBeDefined();
    const result = runCli([join(CONFORMANCE, failing!.file)]);
    expect(result.exitCode).not.toBe(0);
    expect(result.stdout).toContain('CHAIN_EMPTY');
  });
});

describe('DUMP corpus pinned on the Server\'s current key', () => {
  // Every pass vector whose registry columns are the Server's own, as
  // verify-core's dump runner holds them. The Server no longer writes an
  // ES256 dump, so that one is read from the frozen 3.0.0 corpus.
  it.each([
    [CONFORMANCE, 'dump/valid'],
    [CONFORMANCE, 'dump/valid-identity'],
    [CONFORMANCE, 'dump/valid-unsigned-history-then-signed'],
    [SERVER_3, 'dump/valid-es256'],
  ])(
    '%s: %s verifies with every key anchored',
    (root, dir) => {
      const pin = currentPin(dir, root);
      const report = verifyDump(loadDump(join(root, dir)), { trustAnchors: [pin] });
      expect(allCodes(report)).toEqual([]);
      expect(report.verdict).toBe('trusted');
      expect(report.keyTrust.order).toBe('written');
      expect(report.keyTrust.unanchoredKeyIds).toEqual([]);
    },
  );

  it('dump/chain-signing-key-unanchored pinned on the vault key fails the planted entry', () => {
    const dir = 'dump/chain-signing-key-unanchored';
    const report = verifyDump(loadDump(join(CONFORMANCE, dir)), { trustAnchors: [currentPin(dir)] });
    expect(allCodes(report)).toContain('CHAIN_SIGNING_KEY_UNANCHORED');
  });

  it('the key-window vectors sign the window they test, so pinned they give the verdict their manifest names', () => {
    // The Server regenerates these three by moving the window the vault key's
    // statements sign, not a vault_signing_keys column, so the walk from a pin
    // reaches the same verdict as the unpinned run and reports no drift.
    for (const dir of ['dump/valid-rotation-boundary', 'dump/chain-key-not-yet-active', 'dump/chain-key-expired']) {
      const vector = dumpVectors.find((v) => v.file === dir);
      expect(vector, dir).toBeDefined();
      const report = verifyDump(loadDump(join(CONFORMANCE, dir)), { trustAnchors: [currentPin(dir)] });
      const codes = allCodes(report);
      expect(codes, dir).not.toContain('CHAIN_KEY_WINDOW_DRIFT');
      if (vector!.expect === 'pass') expect(codes, dir).toEqual([]);
      else expect(codes, dir).toContain(vector!.failureCode);
    }
  });

  // The entry the distrusted key signed from its cutoff on was written before
  // the pinned successor retired it, so the distrust entry and that
  // retirement account for it, as the Server's scan lists it: not verified,
  // and nothing fails.
  it.each([
    ['pinned on its successor', false],
    ['pinned on its successor and on the key itself, beside the dated distrust entry', true],
  ])('a key distrusted from before the entry it signed has that entry accounted for, %s', (_name, pinBoth) => {
    const d = loadDump(join(CONFORMANCE, 'dump/valid-key-succession'));
    const [previous, current] = [d.signingKeys.find((k) => k.status === 'retired')!, d.signingKeys.find((k) => k.status === 'active')!];
    const pin = `sha256:${spkiSha256(current.public_key)}`;
    const previousPin = `sha256:${spkiSha256(previous.public_key)}`;
    const baseline = verifyDump(d, { trustAnchors: [pin] });
    expect(baseline.verdict).toBe('trusted');
    expect(baseline.vault).toMatchObject({ accounted: [], accountedCount: 0 });
    const entry = d.vaultEntries.find((e) => e.signing_key_id === previous.key_id)!;
    const cutoff = new Date(Date.parse(entry.created_at!) - 1).toISOString();
    const trustAnchors = pinBoth ? [previousPin, pin] : [pin];
    const report = verifyDump(d, { trustAnchors, distrustedKeys: [`${previousPin}@${cutoff}`] });
    expect(report.verdict).toBe('trusted');
    expect(report.vault.failureCount).toBe(0);
    expect(report.vault.accountedCount).toBe(1);
    expect(report.vault.accounted).toEqual([{
      code: ACCOUNTED_ENTRY_CODE,
      chain: 'record',
      recordId: entry.record_id,
      orgId: null,
      scopeId: entry.chain_key,
      position: entry.chain_position,
      keyId: previous.key_id,
      detail: expect.stringContaining('the distrust entry accounts for it'),
    }]);
    expect(report.vault.signedEntries).toBe(baseline.vault.signedEntries - 1);
  });

  it('the text report lists accounted key statements under key anchoring, and says how many accounted entries the cap withheld', () => {
    const d = loadDump(join(CONFORMANCE, 'dump/valid-key-succession'));
    const [previous, current] = [d.signingKeys.find((k) => k.status === 'retired')!, d.signingKeys.find((k) => k.status === 'active')!];
    const entry = d.vaultEntries.find((e) => e.signing_key_id === previous.key_id)!;
    const cutoff = new Date(Date.parse(entry.created_at!) - 1).toISOString();
    const report = verifyDump(d, { trustAnchors: [`sha256:${spkiSha256(current.public_key)}`], distrustedKeys: [`sha256:${spkiSha256(previous.public_key)}@${cutoff}`] });
    // Neither shape is in the corpus: a statement the distrust entry accounts
    // for, and more accounted entries than the report lists.
    const note = { keyId: previous.key_id, statementId: 'st-1', detail: 'a closure by a distrusted key, accounted for' };
    const text = formatDumpReportText({
      ...report,
      keyTrust: { ...report.keyTrust, accounted: [note] },
      vault: { ...report.vault, accountedCount: 1003 },
    });
    expect(text).toContain(`    accounted for: key ${previous.key_id}: a closure by a distrusted key, accounted for`);
    expect(text).toContain('  accounted for: 1003 (signed by a distrusted key before its retirement; not verified)');
    expect(text).toContain('    ... and 1002 more not shown (1003 total)');
  });

  it('the CLI lists an accounted entry in text and JSON and exits 0', () => {
    const dir = join(CONFORMANCE, 'dump/valid-key-succession');
    const d = loadDump(dir);
    const [previous, current] = [d.signingKeys.find((k) => k.status === 'retired')!, d.signingKeys.find((k) => k.status === 'active')!];
    const entry = d.vaultEntries.find((e) => e.signing_key_id === previous.key_id)!;
    const cutoff = new Date(Date.parse(entry.created_at!) - 1).toISOString();
    const argv = [dir, '--trust-anchor', `sha256:${spkiSha256(current.public_key)}`, '--distrusted-key', `sha256:${spkiSha256(previous.public_key)}@${cutoff}`];
    const text = runCli(argv);
    expect(text.exitCode).toBe(EXIT_OK);
    expect(text.stdout).toContain('[PASS]');
    expect(text.stdout).toContain('  accounted for: 1 (signed by a distrusted key before its retirement; not verified)');
    expect(text.stdout).toContain(`    [${ACCOUNTED_ENTRY_CODE}] Record ${entry.record_id} pos ${entry.chain_position} key ${previous.key_id}: `);
    const json = runCli([...argv, '-f', 'json']);
    expect(json.exitCode).toBe(EXIT_OK);
    const vault = (JSON.parse(json.stdout) as VerifyReport).vault;
    expect(vault.accountedCount).toBe(1);
    expect(vault.accounted[0]).toMatchObject({ code: ACCOUNTED_ENTRY_CODE, position: entry.chain_position, keyId: previous.key_id });
  });

  it('pinned on the genesis key of a rotation, the closure its unanchored successor signed is KEY_CLOSURE_INVALID, as the Server scan grades it', () => {
    // The successor is reached but not anchored from the genesis pin, and no
    // key surface publishes it, so its closure of the genesis key is one an
    // offline walk over the published statements cannot verify.
    const d = loadDump(join(CONFORMANCE, 'dump/valid-key-succession'));
    const [previous, current] = [d.signingKeys.find((k) => k.status === 'retired')!, d.signingKeys.find((k) => k.status === 'active')!];
    const report = verifyDump(d, { trustAnchors: [`sha256:${spkiSha256(previous.public_key)}`] });
    expect(report.verdict).toBe('failed');
    expect(report.keyTrust.unanchoredKeyIds).toContain(current.key_id);
    const closure = d.keyStatements.find((st) => st.kind === 'closure')!;
    expect(report.keyTrust.findings).toEqual([expect.objectContaining({ code: 'KEY_CLOSURE_INVALID', keyId: previous.key_id, statementId: closure.id })]);
    expect(report.keyTrust.findings[0]!.detail).toContain(`${current.key_id}, which is reached but not anchored`);
  });

  it('refuses a pinned key distrusted with no instant, as the Server refuses to start with it', () => {
    const pin = currentPin('dump/valid');
    expect(() => verifyDump(loadDump(join(CONFORMANCE, 'dump/valid')), { trustAnchors: [pin], distrustedKeys: [pin] })).toThrow(/is a trust anchor and a distrusted key with no instant,/);
  });

  it('refuses an option it does not read', () => {
    const dump = loadDump(join(CONFORMANCE, 'dump/valid'));
    expect(() => verifyDump(dump, { trustAnchor: [currentPin('dump/valid')] } as never)).toThrow(/verifyDump: unknown option trustAnchor\. It reads agentKeys, federationKeys, allowAfterRetirement, anchorDocuments, asOf, trustAnchors, distrustedKeys/);
  });
});

function loadKeys(options: VectorOptions | undefined): VerifyExportOptions {
  const out: VerifyExportOptions = {};
  if (options?.keysFile) {
    out.publicKeys = JSON.parse(
      readFileSync(join(CONFORMANCE, options.keysFile), 'utf-8'),
    ) as Record<string, string>;
  }
  if (options?.requireKeyId !== undefined) out.requireKeyId = options.requireKeyId;
  if (options?.requireSuppliedKeys !== undefined) {
    out.requireSuppliedKeys = options.requireSuppliedKeys;
  }
  if (options?.agentKeysFile) {
    out.agentKeys = JSON.parse(
      readFileSync(join(CONFORMANCE, options.agentKeysFile), 'utf-8'),
    ) as VerifyExportOptions['agentKeys'];
  }
  if (options?.trustAnchors) out.trustAnchors = options.trustAnchors;
  return out;
}

describe('EXPORT conformance corpus (manifest-export.json)', () => {
  it('manifest carries the full required export failure-code set', () => {
    const codes = new Set(exportVectors.map((v) => v.failureCode).filter(Boolean));
    for (const required of [
      'CHAIN_POSITION_GAP',
      'CHAIN_GENESIS_INVALID',
      'CHAIN_LINK_BROKEN',
      'CHAIN_HASH_MISMATCH',
      'CHAIN_MALFORMED_ENTRY',
      'CHAIN_COSE_DECODE_FAILED',
      'CHAIN_COSE_HEADER_MISMATCH',
      'CHAIN_SIGNATURE_INVALID',
      'CHAIN_SIGNATURE_MISSING_KEY',
      'CHAIN_KEY_POLICY_VIOLATION',
      'CHAIN_PAYLOAD_BINDING_MISMATCH',
      'CHAIN_EMPTY',
      'UNSUPPORTED_FORMAT',
    ] as const) {
      expect(codes.has(required), `missing required export vector for ${required}`).toBe(true);
    }
    expect(exportVectors.some((v) => v.expect === 'pass')).toBe(true);
  });

  exportVectors.forEach((vector, idx) => {
    const label = `[${idx}] ${vector.file} -> ${vector.expect}${vector.failureCode ? ` (${vector.failureCode})` : ''}`;
    it.skipIf(uncomputable(vector).length > 0)(label, () => {
      const exportDoc = JSON.parse(
        readFileSync(join(CONFORMANCE, vector.file), 'utf-8'),
      ) as RecordAuditExportInput;
      const result = verifyAuditExport(exportDoc, loadKeys(vector.options));

      if (vector.expectVerdict !== undefined) expect(result.verdict).toBe(vector.expectVerdict);
      else if (vector.expect === 'pass' && vector.options?.trustAnchors) expect(result.verdict).toBe('trusted');
      if (vector.expectSignatureCoverage) {
        expect(result.signatureCoverage.signed).toBe(vector.expectSignatureCoverage.signed);
        expect(result.signatureCoverage.unsigned).toBe(vector.expectSignatureCoverage.unsigned);
        expect(result.signatureCoverage.skipped).toBe(vector.expectSignatureCoverage.skipped);
      }

      if (vector.expect === 'pass') {
        expect(
          result.valid,
          `expected pass but broke at ${JSON.stringify(result.brokenAt)}`,
        ).toBe(true);
        return;
      }

      expect(result.valid, `expected fail but verified clean`).toBe(false);
      expect(result.brokenAt, `expected a brokenAt for a failing vector`).toBeDefined();
      expect(
        result.brokenAt?.code,
        `expected ${vector.failureCode}, got ${result.brokenAt?.code}`,
      ).toBe(vector.failureCode);
      if (vector.brokenAt !== undefined) {
        expect(
          result.brokenAt?.position,
          `expected break at position ${vector.brokenAt}, got ${result.brokenAt?.position}`,
        ).toBe(vector.brokenAt);
      }
    });
  });

  it('CLI verifies a valid export file and exits 0', () => {
    const valid = exportVectors.find((v) => v.expect === 'pass' && !v.options?.requireKeyId);
    expect(valid).toBeDefined();
    const unpinned = runCli([join(CONFORMANCE, valid!.file), '--report-format=json']);
    expect(unpinned.exitCode).toBe(EXIT_OK);
    expect(JSON.parse(unpinned.stdout)).toMatchObject({ valid: true, verdict: 'unanchored', keyTrust: { status: 'no_anchor' } });
    const anchoredFrom = (JSON.parse(readFileSync(join(CONFORMANCE, valid!.file), 'utf-8')) as RecordAuditExportInput)
      .exportMetadata.anchoredFrom!;
    const pinned = runCli([join(CONFORMANCE, valid!.file), '--report-format=json', '--trust-anchor', anchoredFrom]);
    expect(pinned.exitCode).toBe(EXIT_OK);
    expect(JSON.parse(pinned.stdout)).toMatchObject({ valid: true, verdict: 'trusted', keyTrust: { status: 'walked', anchoredFromPinned: true } });
  });

  it('CLI exits nonzero on a failing export file and names the code', () => {
    const failing = exportVectors.find((v) => v.failureCode === 'CHAIN_EMPTY');
    expect(failing).toBeDefined();
    const result = runCli([join(CONFORMANCE, failing!.file), '--report-format=json']);
    expect(result.exitCode).not.toBe(0);
    const parsed = JSON.parse(result.stdout) as { brokenAt?: { code: string } };
    expect(parsed.brokenAt?.code).toBe('CHAIN_EMPTY');
  });
});

describe('CLI auto-detect: export-file path branches to verify-core', () => {
  let dir: string;

  it('detects an /audit-export JSON file and runs the export verifier', () => {
    dir = mkdtempSync(join(tmpdir(), 'agledger-verify-export-'));
    try {
      // A minimal export with an unsupported format version forces a
      // deterministic FAIL through the export path without needing signed
      // bytes; the point here is that the file-detection branch fired.
      const exportDoc = {
        exportMetadata: {
          recordId: 'rec-1',
          exportFormatVersion: '1.0',
          canonicalization: 'RFC8949-CDE',
        },
        entries: [],
      };
      const file = join(dir, 'audit-export.json');
      writeFileSync(file, JSON.stringify(exportDoc));
      const result = runCli([file, '--report-format=json']);
      expect(result.exitCode).not.toBe(0);
      const parsed = JSON.parse(result.stdout) as { recordId: string; brokenAt?: { code: string } };
      expect(parsed.recordId).toBe('rec-1');
      expect(parsed.brokenAt?.code).toBe('UNSUPPORTED_FORMAT');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('rejects a JSON file that is neither a dump dir nor an export document', () => {
    dir = mkdtempSync(join(tmpdir(), 'agledger-verify-bad-'));
    try {
      const file = join(dir, 'random.json');
      writeFileSync(file, JSON.stringify({ hello: 'world' }));
      const result = runCli([file]);
      expect(result.exitCode).toBe(EXIT_CANNOT_VERIFY);
      expect(result.stderr).toContain('is not a dump directory, a record\'s audit export (exportMetadata + entries), nor a page of a walk of GET /v1/audit-vault/export or GET /v1/audit-vault/schema-chain/export');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
