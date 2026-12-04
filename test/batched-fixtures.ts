import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { join } from 'node:path';
import { decode as cborDecode, encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import type { BatchHeadDump, BatchLeafDump } from '../src/batches.js';
import { loadDump } from '../src/loader.js';
import type { Dump } from '../src/types.js';

/**
 * A dump from a Server on the batched signing cadence, built here from the
 * dump format: `dump/valid` with every entry rewritten to carry the batch
 * marker and an empty signature under a key this test holds, one signed head
 * over all of them, and a leaf row per entry.
 */

export const VALID = join(import.meta.dirname, '..', 'testdata', 'conformance', 'dump', 'valid');
export const HEAD_CTY = 'application/vnd.agledger.batch-head+cbor';
export const LEAF_FORMAT = 'chain-key-uuid16.position-u64be.entry-sha256';

export const sha256 = (...parts: Uint8Array[]): Buffer => {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
};

export function merkleRoot(leaves: readonly Uint8Array[]): Buffer {
  if (leaves.length === 1) return sha256(Uint8Array.of(0), leaves[0]!);
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return sha256(Uint8Array.of(1), merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}

export function merklePath(leaves: readonly Uint8Array[], m: number): Buffer[] {
  if (leaves.length === 1) return [];
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return m < k
    ? [...merklePath(leaves.slice(0, k), m), merkleRoot(leaves.slice(k))]
    : [...merklePath(leaves.slice(k), m - k), merkleRoot(leaves.slice(0, k))];
}

export function leafBytes(chainKey: string, position: number, entryHash: string): Uint8Array {
  const out = Buffer.alloc(56);
  Buffer.from(chainKey.replaceAll('-', ''), 'hex').copy(out, 0);
  out.writeBigUInt64BE(BigInt(position), 16);
  Buffer.from(entryHash, 'hex').copy(out, 24);
  return out;
}

export const pair = generateKeyPairSync('ml-dsa-87');
export const PUBLIC_KEY = pair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
export const KID = createHash('sha256').update(Buffer.from(PUBLIC_KEY, 'base64')).digest('hex').slice(0, 16);

export function signHead(id: string, leaves: readonly Uint8Array[], createdAt: string): BatchHeadDump {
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
export function batchedDump(): Dump & { batchHeads: BatchHeadDump[]; batchLeaves: BatchLeafDump[] } {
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
