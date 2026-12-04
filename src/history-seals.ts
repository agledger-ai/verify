/**
 * The history seal in a dump: `vault_history_seals.ndjson` (one row per seal)
 * and `vault_history_seal_leaves.ndjson` (one row per in-scope chain leaf, with
 * its RFC 9162 inclusion path). When a Server retires an Ed25519, ES256 or
 * ES384 vault key from a process that signs with ML-DSA, it writes one seal:
 * an ML-DSA signature over a Merkle root with one leaf per chain, each that
 * chain's tip at the retirement. On a walk that reaches an ML-DSA key, every
 * entry a classical key signed is held to the seal covering that key;
 * verify-core does that, this module hands it the two files.
 */
import {
  planHistorySeals,
  resolveHistorySealLeaf,
  type HistorySealCover,
  type HistorySealLeaf,
  type HistorySealPlan,
  type HistorySealProofInput,
  type HistorySealVerdict,
  type KeyRegistry,
  type KeyTrust,
} from '@agledger/verify-core';
import { batchChainKey } from './batches.js';

/** One line of vault_history_seals.ndjson. */
export interface HistorySealDump {
  id: string;
  /** The classical key whose retirement wrote the seal. */
  retired_key_id: string;
  /** The ML-DSA key that signed it. */
  signing_key_id: string;
  tree_size: number;
  /** Lowercase hex; bound to the root the seal signs. */
  root_hash: string;
  /** The signed seal, base64. */
  cose_sign1: string;
  created_at: string | null;
}

/** One line of vault_history_seal_leaves.ndjson. */
export interface HistorySealLeafDump {
  seal_id: string;
  leaf_index: number;
  /**
   * The uuid the leaf hashes: the record id, a schema chain's checkpoint key,
   * or the all-zero uuid for the platform-ops chain.
   */
  chain_key: string;
  /** The chain's tip position when the seal was written. */
  chain_position: number;
  /** The tip entry's hash, lowercase hex. */
  entry_hash: string;
  /** Lowercase hex node hashes, leaf to root. */
  audit_path: string[];
}

const HEX64 = /^[0-9a-f]{64}$/;

/** A leaf row held small: the path as bytes, or null when the row's path is not hex hashes. */
interface HeldLeaf {
  chainKey: string;
  chainPosition: number;
  entryHash: string;
  leafIndex: number;
  path: Buffer | null;
}

/** One chain's proofs, by seal id (lowercase). */
export type HistorySealProofs = ReadonlyMap<string, HistorySealProofInput>;

/**
 * The dump's history seals, judged once against the key walk, and their
 * leaves by chain. Leaves are held until their chain is walked and released
 * after, as batch leaves are. With no walk (`trust` null), nothing is held to
 * a seal, so no leaf is kept.
 */
export class DumpHistorySeals {
  /** Every seal judged, and which seal covers which classical key. */
  readonly plan: HistorySealPlan;
  /** Rows in vault_history_seals.ndjson. */
  readonly sealCount: number;
  private readonly leaves = new Map<string, Map<string, HeldLeaf>>();

  constructor(seals: readonly HistorySealDump[], leaves: Iterable<HistorySealLeafDump>, keys: KeyRegistry, trust: KeyTrust | null) {
    this.sealCount = seals.length;
    this.plan = planHistorySeals(
      seals.map((s) => ({
        id: s.id,
        retiredKeyId: s.retired_key_id,
        signingKeyId: s.signing_key_id,
        coseSign1: s.cose_sign1,
        createdAt: s.created_at,
        treeSize: s.tree_size,
        rootHash: s.root_hash,
      })),
      keys,
      trust,
    );
    if (trust === null) return;
    for (const leaf of leaves) {
      if (typeof leaf?.chain_key !== 'string' || typeof leaf.seal_id !== 'string') continue;
      const chain = leaf.chain_key.toLowerCase();
      const seal = leaf.seal_id.toLowerCase();
      const held = this.leaves.get(chain) ?? new Map<string, HeldLeaf>();
      // The Server writes one leaf per chain per seal. Where a dump lists two,
      // the first stands; it has to verify like any other.
      if (!held.has(seal)) {
        const path: unknown = leaf.audit_path;
        held.set(seal, {
          chainKey: leaf.chain_key,
          chainPosition: leaf.chain_position,
          entryHash: String(leaf.entry_hash),
          leafIndex: leaf.leaf_index,
          path: Array.isArray(path) && path.every((h): h is string => typeof h === 'string' && HEX64.test(h))
            ? Buffer.from(path.join(''), 'hex')
            : null,
        });
      }
      this.leaves.set(chain, held);
    }
  }

  /** One chain's inclusion proof in each seal that has a leaf for it, by seal id (lowercase). */
  proofsFor(dumpChainKey: string): HistorySealProofs {
    const out = new Map<string, HistorySealProofInput>();
    for (const [seal, leaf] of this.leaves.get(batchChainKey(dumpChainKey).toLowerCase()) ?? []) {
      const auditPath: string[] = [];
      if (leaf.path === null) {
        // Not hex hashes: verify-core refuses the proof and says so.
        auditPath.push('');
      } else {
        for (let at = 0; at < leaf.path.length; at += 32) auditPath.push(leaf.path.subarray(at, at + 32).toString('hex'));
      }
      out.set(seal, {
        leaf: { chainKey: leaf.chainKey, chainPosition: leaf.chainPosition, entryHash: leaf.entryHash },
        leafIndex: leaf.leafIndex,
        auditPath,
      });
    }
    return out;
  }

  /** Drop a chain's leaves once it has been walked. */
  release(dumpChainKey: string): void {
    this.leaves.delete(batchChainKey(dumpChainKey).toLowerCase());
  }
}

/**
 * Where a row a classical key signed at `position` stands against the seal
 * covering that key, for a row verify-core does not walk itself (a vault
 * checkpoint). `tipHashAt` returns the hash of the chain's entry at a
 * position, or undefined when the dump holds none there. Null when the key is
 * held to no seal; `unsealed` when no seal covers it; otherwise `sealed` or
 * the failure with its detail, worded as verify-core words an entry's.
 */
export function sealStanding(
  plan: HistorySealPlan,
  keyId: string,
  chainKey: string,
  proofs: HistorySealProofs,
  position: number,
  tipHashAt: (position: number) => string | undefined,
  what: string,
):
  | null
  | { state: 'sealed' }
  | { state: 'unsealed'; detail: string }
  | { state: 'failed'; code: 'HISTORY_SEAL_INVALID' | 'HISTORY_SEAL_EXCEEDED' | 'HISTORY_SEAL_MISSING_CHAIN' | 'CHAIN_UNSUPPORTED_ALGORITHM'; detail: string } {
  const cover: HistorySealCover | null = plan.coverOf(keyId);
  if (cover === null) return null;
  if (cover.state === 'unsealed') return { state: 'unsealed', detail: cover.detail };
  if (cover.state === 'unsupported') return { state: 'failed', code: 'CHAIN_UNSUPPORTED_ALGORITHM', detail: cover.detail };
  if (cover.state === 'invalid') return { state: 'failed', code: 'HISTORY_SEAL_INVALID', detail: cover.detail };
  const seal: HistorySealVerdict = cover.seal;
  let leaf: HistorySealLeaf = resolveHistorySealLeaf(seal, chainKey, proofs.get(seal.id.toLowerCase()));
  if (leaf.state === 'ok') {
    const tip = tipHashAt(leaf.chainPosition);
    if (tip === undefined) {
      leaf = { state: 'invalid', detail: `History seal ${seal.id} seals this chain at position ${leaf.chainPosition}, and the dump holds no entry there to compare.` };
    } else if (tip !== leaf.entryHash) {
      leaf = { state: 'invalid', detail: `History seal ${seal.id} seals this chain at position ${leaf.chainPosition} with entry hash ${leaf.entryHash.slice(0, 16)}..., and the entry at that position hashes to ${tip.slice(0, 16)}...` };
    }
  }
  if (leaf.state === 'missing') {
    return { state: 'failed', code: 'HISTORY_SEAL_MISSING_CHAIN', detail: `${what} is signed by key ${keyId}, and history seal ${seal.id}, which covers that key, has no leaf for this chain.` };
  }
  if (leaf.state === 'invalid') return { state: 'failed', code: 'HISTORY_SEAL_INVALID', detail: leaf.detail };
  if (position > leaf.chainPosition) {
    return { state: 'failed', code: 'HISTORY_SEAL_EXCEEDED', detail: `${what} at position ${position} is signed by key ${keyId}, and history seal ${seal.id}, which covers that key, sealed this chain at position ${leaf.chainPosition}.` };
  }
  return { state: 'sealed' };
}
