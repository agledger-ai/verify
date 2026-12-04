import { describe, it, expect, vi } from 'vitest';

/**
 * A Node.js build that cannot LOAD an ML-DSA key, verifying a dump from a
 * Server on the batched cadence under an ML-DSA key: the batched entries'
 * key and the batch head's key are both refused by this host, so the dump
 * reads as could-not-compute (COULD NOT VERIFY), never as a malformed key.
 */
const ML_DSA_OID_PREFIX = Buffer.from('300b06096086480165030403', 'hex');

vi.mock('node:crypto', async () => {
  const actual = await vi.importActual<typeof import('node:crypto')>('node:crypto');
  const isMlDsa = (input: unknown): boolean => {
    const key = input !== null && typeof input === 'object' && 'key' in input ? (input as { key: unknown }).key : input;
    return key instanceof Uint8Array && Buffer.from(key).subarray(4, 16).equals(ML_DSA_OID_PREFIX);
  };
  return {
    ...actual,
    default: actual,
    createPublicKey: (input: unknown) => {
      if (isMlDsa(input)) throw Object.assign(new Error('error:1E08010C:DECODER routines::unsupported'), { code: 'ERR_OSSL_UNSUPPORTED' });
      return (actual.createPublicKey as (...a: unknown[]) => unknown)(input);
    },
  };
});

const { resolveKeyAlgorithm } = await import('@agledger/verify-core');
const { verifyDump } = await import('../src/dump-verifier.js');
const { PUBLIC_KEY, batchedDump } = await import('./batched-fixtures.js');

describe('a batched ML-DSA dump on a host that cannot load ML-DSA keys', () => {
  it('the simulation holds: the key does not load', () => {
    expect(resolveKeyAlgorithm(PUBLIC_KEY)).toBe('unparseable');
  });

  it('reads COULD NOT VERIFY, every failure a check this host could not compute', () => {
    const report = verifyDump(batchedDump());
    expect(report.verdict).toBe('unverifiable');
    expect(new Set(report.vault.failures.map((f) => f.code))).toEqual(new Set(['CHAIN_UNSUPPORTED_ALGORITHM']));
    expect(report.uncomputable.algorithms).toEqual([{ algorithm: 'ML-DSA-87', cause: 'host' }]);
  });

  it('with an entry altered, is failed and names that entry', () => {
    const dump = batchedDump();
    dump.vaultEntries[2]!.payload_hash = 'cc'.repeat(32);
    const report = verifyDump(dump);
    expect(report.verdict).toBe('failed');
    expect(report.brokenAt?.code).not.toBe('CHAIN_UNSUPPORTED_ALGORITHM');
  });
});
