/**
 * The issuer a Server signs under moves only through an announced change on
 * the platform-ops chain. The tracker reads only signed bytes, so these
 * envelopes carry an empty signature: the chain walk grades signatures.
 */
import { join } from 'node:path';
import { encode, rfc8949EncodeOptions } from 'cborg';
import { describe, expect, it } from 'vitest';
import { verifyDump } from '../src/dump-verifier.js';
import { IssuerContinuity, PLATFORM_CHAIN_KEY } from '../src/issuer-continuity.js';
import { loadDump } from '../src/loader.js';
import type { VaultEntryDump } from '../src/types.js';

const OLD = 'https://old.example';
const NEW = 'https://new.example';
const RECORD = '019a0000-0000-7000-8000-000000000001';

let n = 0;
function row(chainKey: string, iss: string, createdAt: string, entryType = 'RECORD_STATE_CHANGE', payload: Record<string, unknown> = {}, id?: string): VaultEntryDump {
  n += 1;
  const prot = encode(new Map<number, unknown>([[15, new Map<number, unknown>([[1, iss]])]]), rfc8949EncodeOptions);
  const body = encode({ predicate: { payload } }, rfc8949EncodeOptions);
  const env = Buffer.concat([Buffer.from([0xd2]), Buffer.from(encode([prot, new Map(), body, new Uint8Array(64)], rfc8949EncodeOptions))]);
  return {
    id: id ?? `row-${n}`,
    record_id: chainKey,
    chain_key: chainKey,
    entry_type: entryType,
    payload,
    chain_position: n,
    created_at: createdAt,
    cose_sign1: env.toString('base64'),
  } as unknown as VaultEntryDump;
}

function walk(rows: VaultEntryDump[]) {
  const t = new IssuerContinuity();
  for (const r of rows) t.observe(r.chain_key as string, r);
  return t.findings();
}

const announce = row(PLATFORM_CHAIN_KEY, OLD, '2026-12-01T00:00:01Z', 'ISSUER_CHANGE_ANNOUNCED', { issuer: OLD, nextIssuer: NEW, instanceId: 'i' }, 'ann-1');
const changed = row(PLATFORM_CHAIN_KEY, NEW, '2026-12-01T00:00:03Z', 'ISSUER_CHANGED', { issuer: NEW, previousIssuer: OLD, announcementEntryId: 'ann-1', changedAt: '2026-12-01T00:00:02Z', instanceId: 'i' });

describe('issuer continuity', () => {
  it('one issuer throughout is no finding', () => {
    expect(walk([row(PLATFORM_CHAIN_KEY, OLD, '2026-12-01T00:00:00Z'), row(RECORD, OLD, '2026-12-01T00:00:05Z')])).toEqual([]);
  });

  it('an announced and completed change explains the new issuer, and old-issuer entries after it', () => {
    const rows = [row(PLATFORM_CHAIN_KEY, OLD, '2026-12-01T00:00:00Z'), announce, changed, row(RECORD, NEW, '2026-12-01T00:00:04Z'), row(RECORD, OLD, '2026-12-01T00:00:05Z')];
    expect(walk(rows)).toEqual([]);
  });

  it('a second issuer no change reaches is CHAIN_ISSUER_CHANGE_UNEXPLAINED at its first entry', () => {
    const stray = row(RECORD, NEW, '2026-12-01T00:00:04Z');
    const found = walk([row(PLATFORM_CHAIN_KEY, OLD, '2026-12-01T00:00:00Z'), stray]);
    expect(found).toEqual([expect.objectContaining({ code: 'CHAIN_ISSUER_CHANGE_UNEXPLAINED', scopeId: RECORD, position: stray.chain_position })]);
    expect(found?.[0]?.message).toBe(
      `Chain ${RECORD} pos ${stray.chain_position}: signed under issuer "${NEW}", which neither began the platform-ops chain ("${OLD}") nor is reached by an ISSUER_CHANGE_ANNOUNCED and ISSUER_CHANGED pair on it`,
    );
  });

  it('a change whose announcement was withdrawn, or names another successor, explains nothing', () => {
    const withdraw = row(PLATFORM_CHAIN_KEY, OLD, '2026-12-01T00:00:02Z', 'ISSUER_CHANGE_ANNOUNCED', { issuer: OLD, nextIssuer: null, withdrawnIssuer: NEW, withdrawnEntryId: 'ann-1', instanceId: 'i' });
    expect(walk([row(PLATFORM_CHAIN_KEY, OLD, '2026-12-01T00:00:00Z'), announce, withdraw, changed])).toHaveLength(1);
    const other = row(PLATFORM_CHAIN_KEY, OLD, '2026-12-01T00:00:01Z', 'ISSUER_CHANGE_ANNOUNCED', { issuer: OLD, nextIssuer: 'https://third.example', instanceId: 'i' }, 'ann-1');
    expect(walk([row(PLATFORM_CHAIN_KEY, OLD, '2026-12-01T00:00:00Z'), other, changed])).toHaveLength(1);
  });

  it('an entry under the successor written before its announcement is unexplained', () => {
    const early = row(RECORD, NEW, '2026-12-01T00:00:00.500Z');
    const found = walk([row(PLATFORM_CHAIN_KEY, OLD, '2026-12-01T00:00:00Z'), announce, changed, early]);
    expect(found).toEqual([expect.objectContaining({ code: 'CHAIN_ISSUER_CHANGE_UNEXPLAINED', scopeId: RECORD })]);
    expect(found?.[0]?.message).toBe(
      `Chain ${RECORD} pos ${early.chain_position}: signed under issuer "${NEW}" at 2026-12-01T00:00:00.500Z, before the ISSUER_CHANGE_ANNOUNCED entry that named it`,
    );
  });

  it('a dump with no platform-ops chain leaves the issuer unchecked', () => {
    expect(walk([row(RECORD, OLD, '2026-12-01T00:00:00Z'), row(RECORD, NEW, '2026-12-01T00:00:01Z')])).toBeNull();
  });

  it('the corpus dump with a platform-ops chain verifies clean', () => {
    expect(verifyDump(loadDump(join(import.meta.dirname, '..', 'testdata', 'conformance', 'dump', 'valid-identity'))).ok).toBe(true);
  });
});
