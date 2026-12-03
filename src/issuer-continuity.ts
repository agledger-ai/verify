/**
 * The issuer (CWT `iss`) a Server signs under moves only through a signed
 * procedure on the platform-ops chain: an `ISSUER_CHANGE_ANNOUNCED` entry
 * under the old issuer names the successor, and the first process booted under
 * it signs an `ISSUER_CHANGED` entry under the new issuer naming the old one
 * and the announcement. A withdrawal is an `ISSUER_CHANGE_ANNOUNCED` with
 * `nextIssuer: null` naming the announcement it withdraws.
 *
 * Every entry of every chain is read for the issuer it signs. An issuer that
 * is neither the platform-ops chain's first nor reached by such a pair, or an
 * entry signed under a successor before its announcement, is a finding
 * (CHAIN_ISSUER_CHANGE_UNEXPLAINED). Entries under the old issuer after the
 * change are not: old processes keep signing under it until they stop.
 *
 * Every value read here comes from the signed envelope, never the row.
 */
import { decode as cborDecode } from 'cborg';
import { decodeCoseSign1, decodePredicate, instantMs } from '@agledger/verify-core';
import type { Failure, VaultEntryDump } from './types.js';

/** The platform-ops chain's key: the all-zero record id. */
export const PLATFORM_CHAIN_KEY = '00000000-0000-0000-0000-000000000000';

const COSE_HEADER_CWT_CLAIMS = 15;
const CWT_LABEL_ISS = 1;

/** The signed CWT `iss` of an envelope, or null when it carries none. */
export function signedIssuer(coseSign1: Uint8Array): string | null {
  const parts = decodeCoseSign1(coseSign1);
  if (!parts) return null;
  try {
    const ph = cborDecode(parts.protectedBstr, { useMaps: true }) as Map<number, unknown>;
    const cwt = ph.get(COSE_HEADER_CWT_CLAIMS);
    if (!(cwt instanceof Map)) return null;
    const iss: unknown = cwt.get(CWT_LABEL_ISS);
    return typeof iss === 'string' ? iss : null;
  } catch {
    return null;
  }
}

interface Sighting {
  chainKey: string;
  position: number;
  createdAt: string;
  at: number;
}

interface Announcement {
  issuer: unknown;
  nextIssuer: unknown;
  at: number;
}

interface Change {
  signedUnder: string;
  issuer: unknown;
  previousIssuer: unknown;
  announcementEntryId: unknown;
}

const timeOf = (value: unknown): number => (typeof value === 'string' ? instantMs(value) : Number.NaN);

export class IssuerContinuity {
  private readonly earliest = new Map<string, Sighting>();
  private genesis: string | null = null;
  private platformSeen = false;
  private readonly announcements = new Map<string, Announcement>();
  private readonly withdrawn = new Set<string>();
  private readonly changes: Change[] = [];

  /** Read one vault row. Rows of a chain arrive in position order. */
  observe(chainKey: string, e: VaultEntryDump): void {
    const bytes = typeof e.cose_sign1 === 'string' ? Buffer.from(e.cose_sign1, 'base64') : Buffer.alloc(0);
    const iss = signedIssuer(bytes);
    if (iss === null) return;
    const at = timeOf(e.created_at);
    const seen = this.earliest.get(iss);
    if (!seen || (!Number.isNaN(at) && (Number.isNaN(seen.at) || at < seen.at))) {
      this.earliest.set(iss, { chainKey, position: e.chain_position, createdAt: String(e.created_at), at });
    }
    if (chainKey !== PLATFORM_CHAIN_KEY) return;
    if (!this.platformSeen) {
      this.platformSeen = true;
      this.genesis = iss;
    }
    if (e.entry_type !== 'ISSUER_CHANGE_ANNOUNCED' && e.entry_type !== 'ISSUER_CHANGED') return;
    const parts = decodeCoseSign1(bytes);
    const predicate = parts ? decodePredicate(parts.payloadBstr) : null;
    const signed = predicate?.['payload'];
    if (signed === null || typeof signed !== 'object' || Array.isArray(signed)) return;
    const p = signed as Record<string, unknown>;
    if (e.entry_type === 'ISSUER_CHANGE_ANNOUNCED') {
      if (p['nextIssuer'] === null && typeof p['withdrawnEntryId'] === 'string') this.withdrawn.add(p['withdrawnEntryId']);
      else this.announcements.set(String(e.id), { issuer: p['issuer'], nextIssuer: p['nextIssuer'], at });
      return;
    }
    this.changes.push({ signedUnder: iss, issuer: p['issuer'], previousIssuer: p['previousIssuer'], announcementEntryId: p['announcementEntryId'] });
  }

  /**
   * The findings, one per unexplained issuer at its earliest entry. Null when
   * the dump holds no platform-ops chain (a dump scoped to one org), which
   * leaves the issuer unchecked.
   */
  findings(): Failure[] | null {
    if (!this.platformSeen || this.genesis === null) return null;
    // The issuer each change reached, and from when entries under it are explained.
    const explained = new Map<string, number | null>([[this.genesis, null]]);
    for (const c of this.changes) {
      if (typeof c.issuer !== 'string' || c.signedUnder !== c.issuer || typeof c.announcementEntryId !== 'string') continue;
      const ann = this.announcements.get(c.announcementEntryId);
      if (!ann || this.withdrawn.has(c.announcementEntryId)) continue;
      if (ann.nextIssuer !== c.issuer || ann.issuer !== c.previousIssuer || typeof c.previousIssuer !== 'string') continue;
      if (!explained.has(c.previousIssuer) || explained.has(c.issuer)) continue;
      explained.set(c.issuer, ann.at);
    }
    const out: Failure[] = [];
    for (const [iss, first] of this.earliest) {
      const since = explained.get(iss);
      if (since === undefined) {
        out.push({
          code: 'CHAIN_ISSUER_CHANGE_UNEXPLAINED',
          message: `Chain ${first.chainKey} pos ${first.position}: signed under issuer ${JSON.stringify(iss)}, which neither began the platform-ops chain (${JSON.stringify(this.genesis)}) nor is reached by an ISSUER_CHANGE_ANNOUNCED and ISSUER_CHANGED pair on it`,
          scopeId: first.chainKey,
          position: first.position,
        });
      } else if (since !== null && (Number.isNaN(first.at) || first.at < since)) {
        out.push({
          code: 'CHAIN_ISSUER_CHANGE_UNEXPLAINED',
          message: `Chain ${first.chainKey} pos ${first.position}: signed under issuer ${JSON.stringify(iss)} at ${first.createdAt}, before the ISSUER_CHANGE_ANNOUNCED entry that named it`,
          scopeId: first.chainKey,
          position: first.position,
        });
      }
    }
    return out;
  }
}
