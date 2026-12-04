import { cpSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { decode as cborDecode, encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import { batchChainKey, type BatchHeadDump, type BatchLeafDump } from '../src/batches.js';
import { runCli } from '../src/cli.js';
import { verifyDump } from '../src/dump-verifier.js';
import { loadDump } from '../src/loader.js';
import type { Dump, FailureCode, VerifyReport } from '../src/types.js';
import { verifyDumpStreaming } from '../src/verify-dir.js';

/**
 * A dump from a Server on the batched signing cadence, built here from the
 * dump format: `dump/valid` with every entry rewritten to carry the batch
 * marker and an empty signature under a key this test holds, one signed head
 * over all of them, and a leaf row per entry.
 */

const VALID = join(import.meta.dirname, '..', 'testdata', 'conformance', 'dump', 'valid');
const HEAD_CTY = 'application/vnd.agledger.batch-head+cbor';
const LEAF_FORMAT = 'chain-key-uuid16.position-u64be.entry-sha256';

const sha256 = (...parts: Uint8Array[]): Buffer => {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
};

function merkleRoot(leaves: readonly Uint8Array[]): Buffer {
  if (leaves.length === 1) return sha256(Uint8Array.of(0), leaves[0]!);
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return sha256(Uint8Array.of(1), merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}

function merklePath(leaves: readonly Uint8Array[], m: number): Buffer[] {
  if (leaves.length === 1) return [];
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return m < k
    ? [...merklePath(leaves.slice(0, k), m), merkleRoot(leaves.slice(k))]
    : [...merklePath(leaves.slice(k), m - k), merkleRoot(leaves.slice(0, k))];
}

function leafBytes(chainKey: string, position: number, entryHash: string): Uint8Array {
  const out = Buffer.alloc(56);
  Buffer.from(chainKey.replaceAll('-', ''), 'hex').copy(out, 0);
  out.writeBigUInt64BE(BigInt(position), 16);
  Buffer.from(entryHash, 'hex').copy(out, 24);
  return out;
}

const pair = generateKeyPairSync('ml-dsa-87');
const PUBLIC_KEY = pair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
const KID = createHash('sha256').update(Buffer.from(PUBLIC_KEY, 'base64')).digest('hex').slice(0, 16);

function signHead(id: string, leaves: readonly Uint8Array[], createdAt: string): BatchHeadDump {
  const root = merkleRoot(leaves);
  const payload = cborEncode({
    typ: 'batch-head', iss: 'https://ledger.example', batch: id, treeSize: leaves.length,
    root: Uint8Array.from(root), leaf: LEAF_FORMAT, iat: Math.floor(Date.parse(createdAt) / 1000),
  }, rfc8949EncodeOptions);
  const protectedBstr = cborEncode(new Map<number, unknown>([[1, -50], [3, HEAD_CTY], [4, Uint8Array.from(Buffer.from(KID, 'hex'))]]), rfc8949EncodeOptions);
  const signature = sign(null, cborEncode(['Signature1', protectedBstr, new Uint8Array(0), payload], rfc8949EncodeOptions), pair.privateKey);
  const envelope = Buffer.concat([Buffer.from([0xd2]), Buffer.from(cborEncode([protectedBstr, new Map(), payload, Uint8Array.from(signature)], rfc8949EncodeOptions))]);
  return { id, signing_key_id: KID, tree_size: leaves.length, root_hash: root.toString('hex'), cose_sign1: envelope.toString('base64'), created_at: createdAt };
}

/** `dump/valid` as a Server on the batched cadence writes it. */
function batchedDump(): Dump & { batchHeads: BatchHeadDump[]; batchLeaves: BatchLeafDump[] } {
  const dump = loadDump(VALID);
  const activatedAt = dump.signingKeys[0]!.activated_at;
  dump.signingKeys.push({ ...dump.signingKeys[0]!, key_id: KID, public_key: PUBLIC_KEY, algorithm: 'ML-DSA-87', activated_at: activatedAt });
  // The corpus checkpoints sign the entry hashes this rewrite replaces.
  dump.vaultCheckpoints = [];
  const previous = new Map<string, Buffer>();
  const ordered = [...dump.vaultEntries].toSorted((a, b) => (a.chain_key === b.chain_key ? a.chain_position - b.chain_position : 0));
  for (const e of ordered) {
    const [protected0, , payload] = cborDecode(Buffer.from(e.cose_sign1, 'base64').subarray(1), { useMaps: true }) as [Uint8Array, unknown, Uint8Array];
    const header = cborDecode(protected0, { useMaps: true }) as Map<number, unknown>;
    const prev = previous.get(e.chain_key!) ?? null;
    header.set(1, -50);
    header.set(4, Uint8Array.from(Buffer.from(KID, 'hex')));
    header.set(-65541, 1);
    (header.get(-65537) as Map<number, unknown>).set(2, prev === null ? null : Uint8Array.from(prev));
    const envelope = Buffer.concat([Buffer.from([0xd2]), Buffer.from(cborEncode([cborEncode(header, rfc8949EncodeOptions), new Map(), payload, new Uint8Array(0)], rfc8949EncodeOptions))]);
    const hash = sha256(envelope);
    e.cose_sign1 = envelope.toString('base64');
    e.payload_hash = hash.toString('hex');
    e.previous_hash = prev === null ? null : prev.toString('hex');
    e.signing_key_id = KID;
    previous.set(e.chain_key!, hash);
  }
  const leaves = dump.vaultEntries.map((e) => leafBytes(e.chain_key!, e.chain_position, e.payload_hash));
  const newest = Math.max(...dump.vaultEntries.map((e) => Date.parse(e.created_at)));
  const head = signHead(randomUUID(), leaves, new Date(newest + 2000).toISOString());
  const batchLeaves = dump.vaultEntries.map((e, i) => ({
    batch_id: head.id,
    leaf_index: i,
    chain_key: e.chain_key!,
    chain_position: e.chain_position,
    entry_hash: e.payload_hash,
    audit_path: merklePath(leaves, i).map((h) => h.toString('hex')),
  }));
  return { ...dump, batchHeads: [head], batchLeaves };
}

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
