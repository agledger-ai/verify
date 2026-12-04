/**
 * The batched signing cadence in a dump: `vault_batch_heads.ndjson` (the
 * signed heads) and `vault_batch_leaves.ndjson` (one row per batched entry in
 * the dump's scope, with its RFC 9162 inclusion path). An entry that carries
 * the batch marker has an empty signature and is verified through its leaf
 * and the head the leaf names; verify-core does that, this module hands it
 * the two files.
 */
import { createHash } from 'node:crypto';
import {
  BATCH_PENDING_GRACE_SECONDS,
  buildBatchHeadRegistry,
  type BatchHeadRegistry,
  type BatchProofInput,
  type KeyRegistry,
} from '@agledger/verify-core';

/** One line of vault_batch_heads.ndjson. */
export interface BatchHeadDump {
  id: string;
  signing_key_id: string;
  tree_size: number;
  /** Lowercase hex; bound to the root the head signs. */
  root_hash: string;
  /** The signed head, base64. */
  cose_sign1: string;
  created_at: string | null;
}

/** One line of vault_batch_leaves.ndjson. */
export interface BatchLeafDump {
  batch_id: string;
  leaf_index: number;
  /** The uuid the leaf hashes: the record id, or a schema chain's checkpoint key. */
  chain_key: string;
  chain_position: number;
  entry_hash: string;
  /** Lowercase hex node hashes, leaf to root. */
  audit_path: string[];
}

const SCHEMA_CHAIN_PREFIX = 'schema:';
const SCHEMA_CHECKPOINT_NAMESPACE = 'agledger:schema-chain-checkpoint:v1';
const HEX64 = /^[0-9a-f]{64}$/;
/** 0000-01-01T00:00:00Z, the earliest instant an RFC 3339 string can spell. */
const YEAR_ZERO_MS = -62_167_219_200_000;

/**
 * The uuid a chain's batch leaves hash, from the chain key the dump groups
 * its entries under. A record chain's key is its record id. A schema chain is
 * grouped under `schema:<orgId>` and hashed under the uuid the Server derives
 * from that org id, the same one its checkpoints are filed under.
 */
export function batchChainKey(dumpChainKey: string): string {
  if (!dumpChainKey.startsWith(SCHEMA_CHAIN_PREFIX)) return dumpChainKey;
  const bytes = createHash('sha256')
    .update(`${SCHEMA_CHECKPOINT_NAMESPACE}|${dumpChainKey.slice(SCHEMA_CHAIN_PREFIX.length)}`, 'utf8')
    .digest()
    .subarray(0, 16);
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x80;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = bytes.toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** A leaf row held small: the path as bytes, or null when the row's path is not hex hashes. */
interface HeldLeaf {
  batchId: string;
  leafIndex: number;
  entryHash: string;
  path: Buffer | null;
}

/**
 * The dump's batch heads, judged once, and its leaves by chain. Leaves are
 * held until their chain is walked and released after, so the peak is the
 * leaves file in a compact form, not the rows as parsed.
 */
export class DumpBatches {
  /** Every head by id, with what the verifier concluded about it. */
  readonly heads: BatchHeadRegistry;
  readonly headCount: number;
  /**
   * The instant from which a batched entry with no leaf reads as waiting for
   * its head: 300 seconds before the newest head the dump carries that holds.
   * The Server covers an entry within that time, so an older entry no head
   * covers was left out. Null when the dump carries no head that holds: an
   * entry with the marker and no leaf then fails.
   */
  readonly pendingSince: string | null;
  private readonly treeSizes = new Map<string, number>();
  private readonly leaves = new Map<string, Map<number, HeldLeaf>>();

  constructor(heads: readonly BatchHeadDump[], leaves: Iterable<BatchLeafDump>, keys: KeyRegistry) {
    this.headCount = heads.length;
    this.heads = buildBatchHeadRegistry(
      heads.map((h) => ({
        id: h.id,
        signingKeyId: h.signing_key_id,
        coseSign1: h.cose_sign1,
        createdAt: h.created_at,
        treeSize: h.tree_size,
        rootHash: h.root_hash,
      })),
      keys,
    );
    let newest = Number.NaN;
    for (const h of heads) {
      const id = typeof h.id === 'string' ? h.id.toLowerCase() : '';
      if (Number.isSafeInteger(h.tree_size)) this.treeSizes.set(id, h.tree_size);
      const state = this.heads.get(id)?.state;
      const at = typeof h.created_at === 'string' ? Date.parse(h.created_at) : Number.NaN;
      if ((state === 'ok' || state === 'accounted') && !Number.isNaN(at) && !(at <= newest)) newest = at;
    }
    // A head dated so early that the grace starts before year 0000 dates nothing.
    const graceStart = newest - BATCH_PENDING_GRACE_SECONDS * 1000;
    this.pendingSince = Number.isNaN(newest) || graceStart < YEAR_ZERO_MS ? null : new Date(graceStart).toISOString();
    for (const leaf of leaves) {
      if (typeof leaf?.chain_key !== 'string' || !Number.isSafeInteger(leaf.chain_position)) continue;
      const chain = leaf.chain_key.toLowerCase();
      const held = this.leaves.get(chain) ?? new Map<number, HeldLeaf>();
      // The Server stores one leaf per entry. Where a dump lists two, the
      // first stands; it has to verify like any other.
      if (!held.has(leaf.chain_position)) {
        const path: unknown = leaf.audit_path;
        held.set(leaf.chain_position, {
          batchId: String(leaf.batch_id),
          leafIndex: leaf.leaf_index,
          entryHash: String(leaf.entry_hash),
          path: Array.isArray(path) && path.every((h): h is string => typeof h === 'string' && HEX64.test(h))
            ? Buffer.from(path.join(''), 'hex')
            : null,
        });
      }
      this.leaves.set(chain, held);
    }
  }

  /** The inclusion proof the dump carries for one entry, or null when it lists no leaf for it. */
  proofFor(dumpChainKey: string, position: number): BatchProofInput | null {
    const leaf = this.leaves.get(batchChainKey(dumpChainKey).toLowerCase())?.get(position);
    if (leaf === undefined) return null;
    const auditPath: string[] = [];
    if (leaf.path === null) {
      // Not hex hashes: verify-core refuses the proof and says so.
      auditPath.push('');
    } else {
      for (let at = 0; at < leaf.path.length; at += 32) auditPath.push(leaf.path.subarray(at, at + 32).toString('hex'));
    }
    return {
      batchId: leaf.batchId,
      leafIndex: leaf.leafIndex,
      treeSize: this.treeSizes.get(leaf.batchId.toLowerCase()) ?? 0,
      auditPath,
      entryHash: leaf.entryHash,
    };
  }

  /** Drop a chain's leaves once it has been walked. */
  release(dumpChainKey: string): void {
    this.leaves.delete(batchChainKey(dumpChainKey).toLowerCase());
  }
}
