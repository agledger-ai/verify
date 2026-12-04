import { mkdtempSync, cpSync, rmSync, writeFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { batchChainKey, type BatchHeadDump, type BatchLeafDump } from '../src/batches.js';
import { runCli } from '../src/cli.js';
import { verifyDump } from '../src/dump-verifier.js';
import type { FailureCode, VerifyReport } from '../src/types.js';
import { verifyDumpStreaming } from '../src/verify-dir.js';
import { VALID, batchedDump } from './batched-fixtures.js';

const codes = (report: VerifyReport): FailureCode[] => report.vault.failures.map((f) => f.code);

const scratch: string[] = [];
afterAll(() => { for (const dir of scratch) rmSync(dir, { recursive: true, force: true }); });

/** Write a dump to a directory the CLI can read. */
function onDisk(dump: ReturnType<typeof batchedDump>, files: { heads?: boolean; leaves?: boolean } = {}): string {
  const dir = mkdtempSync(join(tmpdir(), 'agledger-batched-'));
  scratch.push(dir);
  cpSync(VALID, dir, { recursive: true });
  const nd = (rows: readonly unknown[]) => rows.map((r) => JSON.stringify(r)).join('\n') + (rows.length > 0 ? '\n' : '');
  writeFileSync(join(dir, 'audit_vault.ndjson'), nd(dump.vaultEntries));
  writeFileSync(join(dir, 'vault_checkpoints.ndjson'), nd(dump.vaultCheckpoints));
  writeFileSync(join(dir, 'vault_signing_keys.ndjson'), nd(dump.signingKeys));
  if (files.heads !== false) writeFileSync(join(dir, 'vault_batch_heads.ndjson'), nd(dump.batchHeads));
  if (files.leaves !== false) writeFileSync(join(dir, 'vault_batch_leaves.ndjson'), nd(dump.batchLeaves));
  return dir;
}

describe('a dump from a Server that signs in batches', () => {
  it('verifies every entry through its leaf and the signed head', () => {
    const dump = batchedDump();
    const report = verifyDump(dump);
    expect(report.vault.failures).toEqual([]);
    expect(report.ok).toBe(true);
    expect(report.vault).toMatchObject({ signedEntries: dump.vaultEntries.length, batchedEntries: dump.vaultEntries.length, pendingEntries: 0, batchHeadCount: 1 });
  });

  it('reads the two files from a dump directory, and the report says how the entries were signed', () => {
    const dump = batchedDump();
    const dir = onDisk(dump);
    const report = verifyDumpStreaming(dir);
    expect(report.ok).toBe(true);
    expect(report.vault.batchedEntries).toBe(dump.vaultEntries.length);
    const result = runCli([dir]);
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toMatch(/batched {5}: 5 entries signed through 1 batch head\n/);
  });

  it('a dump with neither file fails every marked entry BATCH_UNATTESTED: leaving the files out switches nothing off', () => {
    const dump = batchedDump();
    const report = verifyDumpStreaming(onDisk(dump, { heads: false, leaves: false }));
    expect(report.ok).toBe(false);
    expect(new Set(codes(report))).toEqual(new Set(['BATCH_UNATTESTED']));
    expect(report.vault.signedEntries).toBe(0);
  });

  it('a leaf file without its heads fails BATCH_HEAD_INVALID', () => {
    const report = verifyDumpStreaming(onDisk(batchedDump(), { heads: false }));
    expect(new Set(codes(report))).toEqual(new Set(['BATCH_HEAD_INVALID']));
  });

  it('an entry written after the newest head, with no leaf, is pending and not counted as signed', () => {
    const dump = batchedDump();
    const last = dump.vaultEntries.reduce((a, b) => (Date.parse(a.created_at) >= Date.parse(b.created_at) ? a : b));
    dump.batchLeaves = dump.batchLeaves.filter((l) => !(l.chain_key === last.chain_key && l.chain_position === last.chain_position));
    const report = verifyDump(dump);
    expect(report.ok).toBe(true);
    expect(report.vault).toMatchObject({ signedEntries: dump.vaultEntries.length - 1, pendingEntries: 1 });
  });

  it('an entry with no leaf, written longer before the newest head than an entry waits, fails BATCH_UNATTESTED', () => {
    const dump = batchedDump();
    const first = dump.vaultEntries[0]!;
    dump.batchLeaves = dump.batchLeaves.filter((l) => !(l.chain_key === first.chain_key && l.chain_position === first.chain_position));
    dump.batchHeads[0] = { ...dump.batchHeads[0]!, created_at: new Date(Date.parse(first.created_at) + 301_000).toISOString() };
    const report = verifyDump(dump);
    expect(report.ok).toBe(false);
    expect(codes(report)).toEqual(['BATCH_UNATTESTED']);
  });

  it.each([
    ['a leaf naming another entry hash', (l: BatchLeafDump) => { l.entry_hash = 'ab'.repeat(32); }],
    ['a leaf at another index', (l: BatchLeafDump) => { l.leaf_index = (l.leaf_index + 1) % 5; }],
    ['a path that is not hex hashes', (l: BatchLeafDump) => { l.audit_path = ['nope']; }],
    ['a changed path node', (l: BatchLeafDump) => { l.audit_path[0] = 'cd'.repeat(32); }],
  ])('%s fails BATCH_LEAF_MISMATCH', (_name, edit) => {
    const dump = batchedDump();
    edit(dump.batchLeaves[1]!);
    expect(codes(verifyDump(dump))).toEqual(['BATCH_LEAF_MISMATCH']);
  });

  it.each([
    ['a tree_size column the head does not sign', (h: BatchHeadDump) => { h.tree_size = 6; }],
    ['a root_hash column the head does not sign', (h: BatchHeadDump) => { h.root_hash = 'ef'.repeat(32); }],
    ['a head filed under another key', (h: BatchHeadDump) => { h.signing_key_id = '15d63684b387235c'; }],
    ['a head written before its key was activated', (h: BatchHeadDump) => { h.created_at = '2026-01-01T00:00:00.000Z'; }],
  ])('%s fails every entry it covers BATCH_HEAD_INVALID', (_name, edit) => {
    const dump = batchedDump();
    edit(dump.batchHeads[0]!);
    const report = verifyDump(dump);
    expect(new Set(codes(report))).toEqual(new Set(['BATCH_HEAD_INVALID']));
    expect(report.vault.signedEntries).toBe(0);
  });

  it('an entry edited after its head was signed fails, since its leaf no longer names its hash', () => {
    const dump = batchedDump();
    const e = dump.vaultEntries[0]!;
    e.payload_hash = 'ee'.repeat(32);
    expect(verifyDump(dump).ok).toBe(false);
  });
});

describe('batchChainKey', () => {
  it('is the record id for a record chain', () => {
    const id = randomUUID();
    expect(batchChainKey(id)).toBe(id);
  });

  it('is the uuid the Server derives for a schema chain, the one its checkpoints are filed under', () => {
    expect(batchChainKey('schema:0199a8f0-0000-7000-8000-000000000abc')).toBe('19bdc711-868d-8882-bbf8-1e05b64f1839');
    expect(batchChainKey('schema:__platform__')).toBe('ad7b096a-f779-817c-8e78-579cb35fe463');
  });
});
