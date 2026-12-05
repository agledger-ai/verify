import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { decodeSignedClaim, type AnchorDocumentInput, type VerifyExportResult } from '@agledger/verify-core';
import { verifyDump } from '../src/dump-verifier.js';
import type { Dump, VerifyReport } from '../src/types.js';
import { anchorDoc, exportUnder, PLATFORM_OPS, restoreEpochRow, writeAnchorTree, writeDumpDir, type AnchorSpec } from './anchor-fixtures.js';
import { buildBin } from './built-bin.js';
import { buildHappyDump, cloneDump, stableUuidFromString } from './fixtures.js';

const built = buildBin();
afterAll(() => built.remove());
const run = (...args: string[]) => {
  const r = spawnSync(process.execPath, [built.bin, ...args], { encoding: 'utf8' });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
};

const { dump: happy, key } = buildHappyDump();
const B = stableUuidFromString('record-bbbb');
const tipB = (p: number): string => happy.vaultEntries.find((e) => e.record_id === B && e.chain_position === p)?.payload_hash as string;
const IAT = Date.parse('2026-02-01T01:00:00Z') / 1000;
const AS_OF = '2026-03-01T00:00:00Z';
const spec = (over: Partial<AnchorSpec> = {}): AnchorSpec => ({ chainKey: B, position: 2, tip: tipB(2), iat: IAT, ...over });
const input = (doc: Record<string, unknown>, source = 'doc.json'): AnchorDocumentInput => ({ source, document: doc });
const hex = (c: string): string => c.repeat(64);

/** The happy dump with a platform-ops chain in front holding RESTORE_EPOCH acknowledgements. */
function withPlatformOps(acks: Array<{ iat: number; covered: Parameters<typeof restoreEpochRow>[4] }>): Dump {
  const d = cloneDump(happy);
  const rows: Dump['vaultEntries'] = [];
  for (const [i, a] of acks.entries()) rows.push(restoreEpochRow(key, i + 1, rows.at(-1)?.payload_hash ?? null, a.iat, a.covered));
  d.vaultEntries = [...rows, ...d.vaultEntries];
  return d;
}

const anchorsOf = (r: VerifyReport) => {
  if (r.vault.anchors === null) throw new Error('no anchors report');
  return r.vault.anchors;
};

describe('anchors on a dump', () => {
  it('reports nothing about anchors when none are given', () => {
    const r = verifyDump(happy);
    expect(r.vault.anchors).toBeNull();
    expect(r.ok).toBe(true);
  });

  it('agrees with an anchor over the chain, and says the dump holds no platform-ops chain', () => {
    const r = verifyDump(happy, { anchorDocuments: [input(anchorDoc(key, spec()))] });
    expect(r.ok).toBe(true);
    const a = anchorsOf(r);
    expect(a.applicability).toBe('applied');
    expect(a.platformOpsHeld).toBe(false);
    expect(a.verdicts[0]).toMatchObject({ kind: 'agree', how: 'same_tip', chainKey: B });
    // The anchor that holds the very checkpoint row the dump carries.
    const same = anchorDoc(key, spec({ position: 3, tip: tipB(3) }));
    const dump = cloneDump(happy);
    const row = dump.vaultCheckpoints[0];
    if (row === undefined) throw new Error('fixture');
    row.cose_sign1 = same['coseSign1'] as string;
    const r2 = verifyDump(dump, { anchorDocuments: [input(same)] });
    expect(r2.ok).toBe(true);
    expect(anchorsOf(r2).verdicts[0]).toMatchObject({ kind: 'agree', how: 'same_bytes' });
  });

  it('fails ANCHOR_CHAIN_CUT on an anchor above the last entry, given the read time, and lists it as no_read_time without one', () => {
    const doc = input(anchorDoc(key, spec({ position: 5, tip: hex('a') })));
    const cut = verifyDump(happy, { anchorDocuments: [doc], asOf: AS_OF });
    expect(cut.verdict).toBe('failed');
    expect(cut.brokenAt).toMatchObject({ code: 'ANCHOR_CHAIN_CUT', scopeId: B, position: 5 });
    expect(anchorsOf(cut).judgedThroughIat).toBe(Date.parse(AS_OF) / 1000 - 1);
    const untimed = verifyDump(happy, { anchorDocuments: [doc] });
    expect(untimed.ok).toBe(true);
    expect(anchorsOf(untimed).verdicts[0]).toMatchObject({ kind: 'not_comparable', reason: 'no_read_time' });
    expect(anchorsOf(untimed).applicability).toBe('not_checked');
    // Signed after the read time: listed, not judged.
    const late = verifyDump(happy, { anchorDocuments: [doc], asOf: '2026-02-01T00:30:00Z' });
    expect(late.ok).toBe(true);
    expect(anchorsOf(late).verdicts[0]).toMatchObject({ reason: 'signed_after_read' });
  });

  it('fails ANCHOR_CHAIN_REWRITTEN and ANCHOR_FORK with no read time, since the entries at those positions were in the dump', () => {
    expect(verifyDump(happy, { anchorDocuments: [input(anchorDoc(key, spec({ tip: hex('b') })))] }).brokenAt?.code).toBe('ANCHOR_CHAIN_REWRITTEN');
    const fork = verifyDump(happy, { anchorDocuments: [input(anchorDoc(key, spec()), 'a.json'), input(anchorDoc(key, spec({ tip: hex('c'), iat: IAT + 5 })), 'b.json')] });
    expect(fork.brokenAt?.code).toBe('ANCHOR_FORK');
  });

  it('accounts for a cut a RESTORE_EPOCH on the platform-ops chain covers, with its link checked by the walk', () => {
    const dump = withPlatformOps([{ iat: IAT + 60, covered: [{ recordId: B, lo: 3, hi: 5, finding: 'rewound' }] }]);
    const r = verifyDump(dump, { anchorDocuments: [input(anchorDoc(key, spec({ position: 5, tip: hex('a') })))], asOf: AS_OF });
    expect(r.brokenAt).toBeNull();
    expect(r.ok).toBe(true);
    const a = anchorsOf(r);
    expect(a.platformOpsHeld).toBe(true);
    expect(a.acknowledgements).toEqual([expect.objectContaining({ chainPosition: 1, state: 'verified' })]);
    expect(a.verdicts[0]).toMatchObject({ kind: 'accounted', code: 'ANCHOR_CHAIN_CUT', acknowledgement: { chainPosition: 1, linkChecked: true } });
    // Signed before the anchor, it covers nothing.
    const early = withPlatformOps([{ iat: IAT - 60, covered: [{ recordId: B, lo: 3, hi: 5, finding: 'rewound' }] }]);
    expect(verifyDump(early, { anchorDocuments: [input(anchorDoc(key, spec({ position: 5, tip: hex('a') })))], asOf: AS_OF }).brokenAt?.code).toBe('ANCHOR_CHAIN_CUT');
  });

  it('on a dump that holds the platform-ops chain, reads an anchor of a chain the dump lacks as a cut', () => {
    const dump = withPlatformOps([]);
    dump.vaultEntries = [restoreEpochRow(key, 1, null, IAT, []), ...dump.vaultEntries];
    const missing = stableUuidFromString('record-gone');
    const r = verifyDump(dump, { anchorDocuments: [input(anchorDoc(key, spec({ chainKey: missing, position: 1, tip: hex('d') })))], asOf: AS_OF });
    expect(r.brokenAt).toMatchObject({ code: 'ANCHOR_CHAIN_CUT', scopeId: missing });
  });

  it('on an org-scoped dump, lists an anchor of a chain the dump lacks as chain_not_held', () => {
    const r = verifyDump(happy, { anchorDocuments: [input(anchorDoc(key, spec({ chainKey: stableUuidFromString('record-gone'), position: 1, tip: hex('d') })))], asOf: AS_OF });
    expect(r.ok).toBe(true);
    expect(anchorsOf(r).verdicts[0]).toMatchObject({ kind: 'not_comparable', reason: 'chain_not_held' });
  });

  it('throws TypeError naming the row on an asOf earlier than an entry or checkpoint the dump holds, as the export paths do', () => {
    // The happy dump's entries are signed in May 2025; its checkpoint after them.
    expect(() => verifyDump(happy, { asOf: '2025-01-01T00:00:00Z' })).toThrow(/^verifyDump: asOf 2025-01-01T00:00:00Z is earlier than the checkpoint at position \d+ of record [0-9a-f-]{36}, signed at iat \d+ \(2025-05-18T\d\d:\d\d:\d\d\.000Z\): the dump was read after that\. Give the time the dump was read\.$/);
    const noCheckpoints = cloneDump(happy);
    noCheckpoints.vaultCheckpoints = [];
    expect(() => verifyDump(noCheckpoints, { asOf: '2025-01-01T00:00:00Z' })).toThrow(/is earlier than entry entry-record-aaaa-1 \(position 1 of record [0-9a-f-]{36}\), signed at iat/);
    // Read in the same second as the latest row it holds: the iat is that second, rounded down.
    const latest = Math.max(...[...happy.vaultEntries, ...happy.vaultCheckpoints].map((r) => decodeSignedClaim(Buffer.from(r.cose_sign1 as string, 'base64'))?.iat ?? 0));
    expect(verifyDump(happy, { asOf: new Date(latest * 1000 + 999).toISOString() }).ok).toBe(true);
    expect(() => verifyDump(happy, { asOf: new Date(latest * 1000 - 1).toISOString() })).toThrow(TypeError);
  });

  it('throws TypeError on an asOf that is no instant and on anchorDocuments of the wrong shape', () => {
    expect(() => verifyDump(happy, { anchorDocuments: [], asOf: 'yesterday' })).toThrow(TypeError);
    expect(() => verifyDump(happy, { anchorDocuments: [{ document: {} }] as never })).toThrow(TypeError);
  });
});

describe('agledger-verify --anchor-doc, --as-of and --compliance-record', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'agledger-verify-anchor-cli-'));
  afterAll(() => rmSync(tmp, { recursive: true, force: true }));
  const dumpDir = writeDumpDir(happy);
  const orgScopedNote = 'this dump holds no platform-ops chain';
  const write = (name: string, body: unknown): string => {
    const path = join(tmp, name);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, typeof body === 'string' ? body : JSON.stringify(body));
    return path;
  };

  it('agrees, exits 0, and says what it compared', () => {
    const root = join(tmp, 'agree');
    writeAnchorTree(root, [anchorDoc(key, spec())]);
    const r = run(dumpDir, '--anchor-doc', root);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain('anchor bucket');
    expect(r.stdout).toContain('agree 1, disagree 0');
    expect(r.stdout).toContain(orgScopedNote);
    const json = JSON.parse(run(dumpDir, `--anchor-doc=${root}`, '-f', 'json').stdout) as VerifyReport;
    expect(json.vault.anchors?.verdicts[0]).toMatchObject({ kind: 'agree', objectKey: `vault-anchors/default/${B}/2.json` });
  });

  it('exits 1 on an unaccounted cut with --as-of, naming it as the break', () => {
    const root = join(tmp, 'cut');
    writeAnchorTree(root, [anchorDoc(key, spec({ position: 5, tip: hex('a') }))]);
    const r = run(dumpDir, '--anchor-doc', root, '--as-of', AS_OF);
    expect(r.code).toBe(1);
    expect(r.stdout).toContain('broken at: [ANCHOR_CHAIN_CUT]');
    const plain = run(dumpDir, '--anchor-doc', root);
    expect(plain.code).toBe(0);
    expect(plain.stdout).toContain('Give the time the artifact was read with --as-of to judge it.');
    expect(plain.stdout).toContain('- [read_time_not_given] ');
  });

  it('reads the bucket key from the path and lists a document filed under another key as key_mismatch', () => {
    const doc = anchorDoc(key, spec());
    const path = write(`mis/vault-anchors/default/${B}/3.json`, doc);
    const json = JSON.parse(run(dumpDir, '--anchor-doc', join(tmp, 'mis'), '-f', 'json').stdout) as VerifyReport;
    expect(json.vault.anchors?.verdicts[0]).toMatchObject({ reason: 'key_mismatch', source: path });
  });

  it('lists a readable JSON that is no anchor document as not comparable, and exits 0', () => {
    const path = write('junk.json', { hello: 'world' });
    const r = run(dumpDir, '--anchor-doc', path);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain('not comparable, not_an_anchor_document');
    expect(r.stdout).toContain('no document was compared with a chain');
  });

  it('exits 2 on an unreadable path, a file that is not JSON, a bad --as-of, and a flag given to the wrong target', () => {
    expect(run(dumpDir, '--anchor-doc', join(tmp, 'nope')).code).toBe(2);
    expect(run(dumpDir, '--anchor-doc', write('bad.json', '{not json')).code).toBe(2);
    const json = run(dumpDir, '--anchor-doc', write('bad2.json', 'nope'), '-f', 'json');
    expect(json.code).toBe(2);
    expect(JSON.parse(json.stdout)).toMatchObject({ ok: false, error: { kind: 'input' } });
    expect(run(dumpDir, '--as-of', 'yesterday').code).toBe(2);
    // So is an --as-of earlier than a row the dump holds, naming it.
    const earlyDump = run(dumpDir, '--as-of', '2025-01-01T00:00:00Z');
    expect(earlyDump.code).toBe(2);
    expect(earlyDump.stderr).toMatch(/: --as-of 2025-01-01T00:00:00Z is earlier than the checkpoint at position \d+ of record [0-9a-f-]{36}, signed at iat \d+/);
    expect(run(dumpDir, '--compliance-record', write('cr.json', {})).code).toBe(2);
    const exp = write('export.json', exportUnder(key));
    // An --as-of earlier than the entries the export holds names the entry.
    const early = run(exp, '--as-of', AS_OF);
    expect(early.code).toBe(2);
    expect(early.stderr).toMatch(/--as-of 2026-03-01T00:00:00Z is earlier than the entry at position 1, signed at iat/);
    expect(run(dumpDir, '--acknowledgements', write('ack.json', [])).stderr).toMatch(/^--acknowledgements applies to \/audit-export files and export walks/);
    const empty = join(tmp, 'empty-dir');
    mkdirSync(empty, { recursive: true });
    expect(run(exp, '--anchor-doc', empty).stderr).toMatch(/^--anchor-doc .* is a directory that holds no \.json file, so no anchor document was read/);
    expect(run(exp, '--acknowledgements', empty).stderr).toMatch(/^--acknowledgements .* is a directory that holds no \.json file/);
    const rewind = write('rewind.json', { blocked: false, openFindings: [] });
    const refused = run(exp, '--acknowledgements', rewind);
    expect(refused.code).toBe(2);
    expect(refused.stderr).toMatch(new RegExp(`^--acknowledgements ${rewind} is a GET /v1/admin/vault/rewind response`));
    expect(run(exp, '--compliance-record', write('cr-bad.json', { id: 'x' })).code).toBe(2);
    expect(run(exp, '--compliance-record', join(tmp, 'missing.json')).code).toBe(2);
  });

  describe('on an export', () => {
    const exp = exportUnder(key);
    const file = write('signed-export.json', exp);
    const record = exp.exportMetadata.recordId;
    const tip = (p: number) => exp.entries[p - 1]?.integrity.payloadHash as string;
    const judged = (exp.exportMetadata.checkpointEvidence as { anchorsJudgedThroughIat: number }).anchorsJudgedThroughIat;
    const exportSpec = (over: Partial<AnchorSpec> = {}): AnchorSpec => ({ chainKey: record, position: 2, tip: tip(2), iat: judged - 100, ...over });

    it('agrees and exits 0; reports the coverage and the anchors in text and json', () => {
      const path = write('exp-agree.json', anchorDoc(key, exportSpec()));
      const r = run(file, '--anchor-doc', path);
      expect(r.code).toBe(0);
      expect(r.stdout).toContain('coverage          : lastEntryPosition, coveredThroughPosition, coverage, uncoveredFromPosition, uncoveredEntries held to the entries (the export embeds no checkpoint)\n');
      const embedded = run(join(import.meta.dirname, '..', 'testdata', 'conformance', 'anchor', 'agree', 'export.json'));
      expect(embedded.stdout).toContain('uncoveredEntries held to the entries and the checkpoint\n');
      expect(r.stdout).toMatch(/anchors {11}: 1 document\(s\): agree 1/);
      const json = JSON.parse(run(file, '--anchor-doc', path, '-f', 'json').stdout) as VerifyExportResult;
      expect(json.optionalChecks.anchors).toBe('applied');
      expect(json.anchors.verdicts[0]).toMatchObject({ kind: 'agree' });
    });

    it('exits 1 on a cut, and 0 on an anchor signed after the export was read', () => {
      expect(run(file, '--anchor-doc', write('exp-cut.json', anchorDoc(key, exportSpec({ position: 9, tip: hex('e') })))).code).toBe(1);
      const late = run(file, '--anchor-doc', write('exp-late.json', anchorDoc(key, exportSpec({ position: 9, tip: hex('e'), iat: judged + 1 }))));
      expect(late.code).toBe(0);
      expect(late.stdout).toContain('signed_after_read');
    });

    it('holds an anchor above the last entry, set aside on the export\'s own read time, at not anchored until --as-of judges it', () => {
      const late = write('exp-late-2.json', anchorDoc(key, exportSpec({ position: 9, tip: hex('e'), iat: judged + 1 })));
      const capped = run(file, '--anchor-doc', late, '-f', 'json');
      expect(JSON.parse(capped.stdout)).toMatchObject({ verdict: 'unanchored', valid: true, capped: [{ reason: 'read_time_not_given' }] });
      expect(run(file, '--anchor-doc', late).stdout).toMatch(/not anchored because: 1 reason holds this result at VERIFIED, NOT ANCHORED\n {4}- \[read_time_not_given\] /);
      // Read before the anchor was signed: set aside, nothing holds the verdict.
      const before = new Date((judged + 1) * 1000).toISOString();
      expect(JSON.parse(run(file, '--anchor-doc', late, '--as-of', before, '-f', 'json').stdout)).toMatchObject({ verdict: 'unanchored', capped: [] });
      // Read after it: the anchor shows a cut.
      const after = new Date((judged + 60) * 1000).toISOString();
      const cut = run(file, '--anchor-doc', late, '--as-of', after);
      expect(cut.code).toBe(1);
      expect(cut.stdout).toContain('[ANCHOR_CHAIN_CUT]');
    });

    it('counts the documents of other chains on one line unless --list-anchors', () => {
      const dir = join(tmp, 'other-chains');
      writeAnchorTree(dir, [anchorDoc(key, exportSpec()), anchorDoc(key, exportSpec({ chainKey: stableUuidFromString('elsewhere-1') })), anchorDoc(key, exportSpec({ chainKey: stableUuidFromString('elsewhere-2') }))]);
      const counted = run(file, '--anchor-doc', dir).stdout;
      expect(counted).toContain('[not comparable, other_chain] 2 document(s) are checkpoints of 2 other chain(s), not compared with this one (--list-anchors lists each)');
      const listed = run(file, '--anchor-doc', dir, '--list-anchors').stdout;
      expect(listed.match(/\[not comparable, other_chain\]/g)).toHaveLength(2);
      expect(listed).not.toContain('--list-anchors lists each');
    });

    it('names compliance records of another record in the text report', () => {
      const other = write('cr-other.json', { id: '7f0c7a0e-8d77-4d0e-9d7a-1f6b2a3c4d5f', recordId: stableUuidFromString('another-record'), recordType: 'risk_assessment', attestation: {}, attestedBy: 'x', attestedAt: '2026-12-03T08:11:44.300Z', createdAt: '2026-12-03T08:11:44.300Z' });
      const r = run(file, '--compliance-record', other);
      expect(r.stdout).toContain('1 compliance record(s) given with --compliance-record belong to another record, and were not held to this one:');
      expect(r.stdout).toContain(`[other record] compliance record 7f0c7a0e-8d77-4d0e-9d7a-1f6b2a3c4d5f belongs to record ${stableUuidFromString('another-record')}; not judged here`);
    });

    it('exits 1 on a compliance record of this record that no entry names', () => {
      const cr = write('cr-unsigned.json', {
        id: '7f0c7a0e-8d77-4d0e-9d7a-1f6b2a3c4d5e',
        recordId: record,
        orgId: exp.exportMetadata.orgId,
        recordType: 'risk_assessment',
        attestation: { framework: 'EU-AI-Act' },
        attestedBy: 'officer@example.com',
        attestedAt: '2026-12-03T08:11:44.300Z',
        createdAt: '2026-12-03T08:11:44.300Z',
        nextSteps: [],
      });
      const r = run(file, '--compliance-record', cr);
      expect(r.code).toBe(1);
      expect(r.stdout).toContain('CONTENT_ROW_UNSIGNED');
    });
  });

  it('keeps the platform-ops note off a dump that holds that chain', () => {
    const dir = writeDumpDir(withPlatformOps([{ iat: IAT + 60, covered: [{ recordId: B, lo: 3, hi: 5, finding: 'rewound' }] }]));
    const root = join(tmp, 'accounted');
    writeAnchorTree(root, [anchorDoc(key, spec({ position: 5, tip: hex('a') }))]);
    const r = run(dir, '--anchor-doc', root, '--as-of', AS_OF);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain('accounted, ANCHOR_CHAIN_CUT');
    expect(r.stdout).not.toContain(orgScopedNote);
    expect(PLATFORM_OPS).toBe('00000000-0000-0000-0000-000000000000');
  });
});
