import { vi } from 'vitest';

/**
 * Anchors on a dump, on a host whose OpenSSL FIPS provider refuses Ed25519 at
 * key LOAD. The chains are signed under ES384, which the host computes; the
 * anchors and acknowledgements under test are signed under an Ed25519 key the
 * dump also holds.
 */
vi.mock('node:crypto', async () => {
  const actual = await vi.importActual<typeof import('node:crypto')>('node:crypto');
  const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
  const refuses = (input: unknown): boolean => {
    const key = input !== null && typeof input === 'object' && 'key' in input ? (input as { key: unknown }).key : input;
    if (key instanceof Uint8Array) return key.length === 44 && Buffer.from(key).subarray(0, 12).equals(ED25519_SPKI_PREFIX);
    return key !== null && typeof key === 'object' && (key as { crv?: string }).crv === 'Ed25519';
  };
  return {
    ...actual,
    default: actual,
    getFips: () => 1,
    createPublicKey: (input: unknown) => {
      if (refuses(input)) throw Object.assign(new Error('error:1E08010C:DECODER routines::unsupported: Failed to read asymmetric key'), { code: 'ERR_OSSL_UNSUPPORTED' });
      return (actual.createPublicKey as (...a: unknown[]) => unknown)(input);
    },
  };
});

const { describe, expect, it } = await import('vitest');
const { verifyDump } = await import('../src/dump-verifier.js');
const { anchorDoc, restoreEpochRow } = await import('./anchor-fixtures.js');
const { buildHappyDump, cloneDump, generateEs384Key, generateKey, signingKeyDump, stableUuidFromString } = await import('./fixtures.js');

const es = generateEs384Key();
const ed = generateKey();
const { dump: base } = buildHappyDump(es);
base.signingKeys.push(signingKeyDump(ed));
const B = stableUuidFromString('record-bbbb');
const tip2 = base.vaultEntries.find((e) => e.record_id === B && e.chain_position === 2)?.payload_hash as string;
const IAT = Date.parse('2026-02-01T01:00:00Z') / 1000;
const AS_OF = '2026-03-01T00:00:00Z';
const cutDoc = (signer: typeof es) => ({ source: 'cut.json', document: anchorDoc(signer, { chainKey: B, position: 5, tip: 'a'.repeat(64), iat: IAT }) });

describe('dump anchors on a host that refuses Ed25519', () => {
  it('the dump verifies with no anchors', () => {
    expect(verifyDump(base).ok).toBe(true);
  });

  it('an agreeing anchor and a cut this host cannot verify both read unverifiable, never failed', () => {
    const agree = verifyDump(base, { anchorDocuments: [{ source: 'a.json', document: anchorDoc(ed, { chainKey: B, position: 2, tip: tip2, iat: IAT }) }], asOf: AS_OF });
    expect(agree.verdict).toBe('unverifiable');
    expect(agree.vault.anchors?.verdicts[0]).toMatchObject({ reason: 'unsupported_algorithm', ifVerified: 'agree' });
    const cut = verifyDump(base, { anchorDocuments: [cutDoc(ed)], asOf: AS_OF });
    expect(cut.verdict).toBe('unverifiable');
    expect(cut.vault.anchors?.verdicts[0]).toMatchObject({ reason: 'unsupported_algorithm', ifVerified: 'ANCHOR_CHAIN_CUT' });
  });

  it('a cut an anchor this host verified shows fails', () => {
    const r = verifyDump(base, { anchorDocuments: [cutDoc(es)], asOf: AS_OF });
    expect(r.verdict).toBe('failed');
    expect(r.brokenAt?.code).toBe('ANCHOR_CHAIN_CUT');
  });

  it('an acknowledgement this host could not verify accounts for nothing here, and the cut it covers reads unverifiable', () => {
    const dump = cloneDump(base);
    dump.vaultEntries = [restoreEpochRow(ed, 1, null, IAT + 60, [{ recordId: B, lo: 3, hi: 5, finding: 'rewound' }]), ...dump.vaultEntries];
    const r = verifyDump(dump, { anchorDocuments: [cutDoc(es)], asOf: AS_OF });
    expect(r.verdict).toBe('unverifiable');
    expect(r.vault.anchors?.acknowledgements[0]?.state).toBe('uncomputable');
    expect(r.vault.anchors?.verdicts[0]).toMatchObject({ kind: 'disagree', code: 'ANCHOR_CHAIN_CUT', acknowledgementUncomputable: { chainPosition: 1 } });
  });
});
