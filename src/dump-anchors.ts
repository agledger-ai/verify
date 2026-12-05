/**
 * A dump held to the anchor bucket: each anchor document compared with the
 * chain it signs, and the dump's own acknowledgements of lost history (the
 * RESTORE_EPOCH entries of its platform-ops chain whose signatures and links
 * the walk verified) accounting for what they cover.
 *
 * A dump carries no read time. With `asOf`, anchors signed after it are
 * listed and not judged; with none, an anchor at or below a chain's last
 * entry is judged (that entry was in the dump) and one above it is listed as
 * `no_read_time` and holds the verdict at best `unanchored` (`capped`).
 */
import {
  anchorDocumentChainKey,
  compareCheckpointAnchors,
  decodeSignedClaim,
  instantMs,
  PLATFORM_OPS_CHAIN_KEY,
  rewindAcknowledgementOf,
  sha256Hex,
  unreadableAnchorVerdict,
  type AnchorDocumentInput,
  type AnchorVerdict,
  type ChainResult,
  type CheckApplicability,
  type KeyRegistry,
  type RewindAcknowledgement,
} from '@agledger/verify-core';
import { batchChainKey } from './batches.js';
import type { Failure, VaultCheckpointDump, VaultEntryDump } from './types.js';

/** What the anchor comparison found on a dump. */
export interface DumpAnchorsReport {
  /** `skipped_no_input` with no documents, `applied` once one was compared, `not_checked` when none could be. */
  applicability: CheckApplicability;
  /** The read time given (`asOf`), or null. */
  asOf: string | null;
  /** The latest signed iat judged: one second before `asOf`, or null with none. */
  judgedThroughIat: number | null;
  /**
   * False on a dump with no platform-ops chain, which an org-scoped dump
   * leaves out: its acknowledgements of lost history are then out of reach,
   * and anchors of chains outside the dump read `chain_not_held`.
   */
  platformOpsHeld: boolean;
  /** RESTORE_EPOCH acknowledgements the platform-ops chain holds, each verified with its link by the walk. */
  acknowledgements: Array<{ entryId: string | null; chainPosition: number; state: RewindAcknowledgement['state']; iat: number }>;
  verdicts: Array<AnchorVerdict & { chainKey: string | null }>;
  counts: { agree: number; disagree: number; accounted: number; notComparable: number };
  /**
   * One sentence for each anchor that verifies and signs a position above
   * the last entry the dump holds of its chain while no read time was given
   * (`asOf`): entries written after the dump cannot be told from a cut, so
   * the dump's verdict reads at best `unanchored` (`VerifyReport.capped`).
   */
  capped: string[];
}

interface HeldChain {
  dumpChainKey: string;
  entries: Array<{ chainPosition: number; payloadHash: unknown }>;
  lastEntryPosition: number | null;
  checkpoints: Array<{ chainPosition: number; coseSign1Sha256: string }>;
}

/** Throw `TypeError` on an `asOf` that is not an RFC 3339 instant. */
export function readAsOf(asOf: unknown): number | null {
  if (asOf === undefined) return null;
  const ms = typeof asOf === 'string' ? instantMs(asOf) : Number.NaN;
  if (Number.isNaN(ms)) throw new TypeError(`asOf must be an RFC 3339 instant (got ${JSON.stringify(asOf)}).`);
  return Math.floor(ms / 1000) - 1;
}

/** Throw `TypeError` on an `anchorDocuments` option that is not `{ source, document, objectKey? }[]`. */
export function assertAnchorDocuments(value: unknown): void {
  if (value === undefined) return;
  if (!Array.isArray(value)) throw new TypeError('anchorDocuments must be an array of { source, document, objectKey? }.');
  value.forEach((d: unknown, i) => {
    const r = d as Record<string, unknown> | null;
    if (r === null || typeof r !== 'object' || typeof r['source'] !== 'string' || !('document' in r) || (r['objectKey'] !== undefined && typeof r['objectKey'] !== 'string')) {
      throw new TypeError(`anchorDocuments[${i}] is not { source: string, document: <parsed JSON>, objectKey?: string }.`);
    }
  });
}

export class DumpAnchors {
  private readonly byChain = new Map<string, AnchorDocumentInput[]>();
  private readonly positions = new Map<string, Set<number>>();
  private readonly unreadable: AnchorVerdict[] = [];
  private readonly held = new Map<string, HeldChain>();
  private readonly acks: RewindAcknowledgement[] = [];
  private platformOpsHeld = false;
  readonly report: DumpAnchorsReport;

  constructor(documents: readonly AnchorDocumentInput[], asOf: string | undefined) {
    const judged = readAsOf(asOf);
    this.report = {
      applicability: documents.length === 0 ? 'skipped_no_input' : 'not_checked',
      asOf: asOf ?? null,
      judgedThroughIat: judged,
      platformOpsHeld: false,
      acknowledgements: [],
      verdicts: [],
      counts: { agree: 0, disagree: 0, accounted: 0, notComparable: 0 },
      capped: [],
    };
    for (const d of documents) {
      const chainKey = anchorDocumentChainKey(d);
      if (chainKey === null) {
        const v = unreadableAnchorVerdict(d);
        if (v !== null) this.unreadable.push(v);
        continue;
      }
      const list = this.byChain.get(chainKey) ?? [];
      list.push(d);
      this.byChain.set(chainKey, list);
      const doc = d.document as { coseSign1: string };
      const claim = decodeSignedClaim(Buffer.from(doc.coseSign1, 'base64'));
      if (claim !== null) {
        const set = this.positions.get(chainKey) ?? new Set<number>();
        set.add(claim.position);
        this.positions.set(chainKey, set);
      }
    }
  }

  /**
   * Take what the comparison needs from one closed chain: the platform-ops
   * chain's acknowledgements, and for a chain some document signs, the
   * entries at the positions the documents name, its last position and its
   * checkpoint envelopes.
   */
  observeChain(dumpChainKey: string, rows: readonly VaultEntryDump[], result: ChainResult, checkpoints: readonly VaultCheckpointDump[]): void {
    if (dumpChainKey === PLATFORM_OPS_CHAIN_KEY) {
      this.platformOpsHeld = true;
      const outcome = new Map(result.entries.map((r) => [r.position, r]));
      for (const row of rows) {
        if (row.entry_type !== 'RESTORE_EPOCH' || row.signing_key_id == null) continue;
        const r = outcome.get(row.chain_position);
        if (r === undefined) continue;
        const state = r.valid && r.signature === 'ok' ? 'verified'
          : r.failure?.code === 'CHAIN_UNSUPPORTED_ALGORITHM' ? 'uncomputable' : null;
        if (state === null) continue;
        const ack = rewindAcknowledgementOf(Buffer.from(String(row.cose_sign1), 'base64'), row.id, state, true);
        if (ack !== null) this.acks.push(ack);
      }
    }
    const uuid = batchChainKey(dumpChainKey).toLowerCase();
    const wanted = this.positions.get(uuid);
    if (!this.byChain.has(uuid)) return;
    const positions = rows.map((r) => r.chain_position).filter((p): p is number => Number.isSafeInteger(p));
    this.held.set(uuid, {
      dumpChainKey,
      entries: rows.filter((r) => wanted?.has(r.chain_position) === true).map((r) => ({ chainPosition: r.chain_position, payloadHash: r.payload_hash })),
      lastEntryPosition: positions.length === 0 ? null : Math.max(...positions),
      checkpoints: checkpoints.flatMap((c) => (typeof c.cose_sign1 === 'string' && Number.isSafeInteger(c.chain_position)
        ? [{ chainPosition: c.chain_position, coseSign1Sha256: sha256Hex(Buffer.from(c.cose_sign1, 'base64')) }]
        : [])),
    });
  }

  /** Compare every document once every chain is closed, and push the failures. */
  finish(keys: KeyRegistry, push: (failure: Failure) => void): void {
    const r = this.report;
    r.platformOpsHeld = this.platformOpsHeld;
    r.acknowledgements = this.acks.map((a) => ({ entryId: a.entryId, chainPosition: a.chainPosition, state: a.state, iat: a.iat }));
    for (const v of this.unreadable) r.verdicts.push({ ...v, chainKey: null });
    for (const [uuid, docs] of this.byChain) {
      const chain = this.held.get(uuid);
      if (chain === undefined && !this.platformOpsHeld) {
        for (const d of docs) {
          r.verdicts.push({
            chainKey: uuid,
            kind: 'not_comparable',
            reason: 'chain_not_held',
            source: d.source,
            ...(d.objectKey !== undefined ? { objectKey: d.objectKey } : {}),
            position: null,
            iat: null,
            keyId: null,
            unsignedDisagreements: [],
            detail: `${d.source}: a checkpoint of chain ${uuid}, which this dump does not hold. The dump has no platform-ops chain, so it is an org-scoped dump of another org's chains or a part of the vault; compare it with a full dump.`,
          });
        }
        continue;
      }
      const comparison = compareCheckpointAnchors(docs, {
        chainKey: uuid,
        entries: chain?.entries ?? [],
        lastEntryPosition: chain?.lastEntryPosition ?? null,
        judgedThroughIat: r.judgedThroughIat,
        readTimeGiven: r.asOf !== null,
        checkpoints: chain?.checkpoints ?? [],
      }, keys, this.acks);
      r.capped.push(...comparison.capped);
      const label = chain === undefined ? uuid : chain.dumpChainKey;
      for (const v of comparison.verdicts) r.verdicts.push({ ...v, chainKey: label });
      for (const f of comparison.findings) {
        push({ code: f.code, message: f.detail, scopeId: label, position: f.position });
      }
    }
    for (const v of r.verdicts) {
      if (v.kind === 'agree') r.counts.agree++;
      else if (v.kind === 'disagree') r.counts.disagree++;
      else if (v.kind === 'accounted') r.counts.accounted++;
      else r.counts.notComparable++;
    }
    if (r.counts.agree + r.counts.disagree + r.counts.accounted > 0
      || r.verdicts.some((v) => v.kind === 'not_comparable' && v.reason === 'unsupported_algorithm')) {
      r.applicability = 'applied';
    }
  }
}
