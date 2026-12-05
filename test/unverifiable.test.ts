import { describe, it, expect, vi } from 'vitest';
import { join } from 'node:path';

/**
 * A host whose OpenSSL FIPS provider is active: getFips() reports 1 and an
 * EdDSA verify() throws, everything else is real. A run whose only failures
 * are the signatures this host could not compute is COULD NOT VERIFY, exit 4;
 * anything else failing beside them is FAIL, exit 1.
 */
vi.mock('node:crypto', async () => {
  const actual = await vi.importActual<typeof import('node:crypto')>('node:crypto');
  const isEd25519 = (key: unknown): boolean => {
    const candidate = key !== null && typeof key === 'object' && 'key' in key ? (key as { key: unknown }).key : key;
    return candidate !== null && typeof candidate === 'object'
      && (candidate as { asymmetricKeyType?: string }).asymmetricKeyType === 'ed25519';
  };
  return {
    ...actual,
    default: actual,
    getFips: () => 1,
    verify: (algorithm: unknown, data: unknown, key: unknown, signature: unknown) => {
      if (isEd25519(key)) {
        const err: Error & { code?: string } = new Error('error:03000096:digital envelope routines::operation not supported for this keytype');
        err.code = 'ERR_OSSL_EVP_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE';
        throw err;
      }
      return (actual.verify as (...a: unknown[]) => boolean)(algorithm, data, key, signature);
    },
  };
});

const { unverifiableDetail } = await import('@agledger/verify-core');
const { generateKeyPairSync } = await import('node:crypto');
const { runCli, EXIT_UNVERIFIABLE, EXIT_VERIFICATION_FAILED } = await import('../src/cli.js');
const { verifyDump } = await import('../src/dump-verifier.js');
const { buildHappyDump, cloneDump, pinOf } = await import('./fixtures.js');
type VerifyReport = import('../src/types.js').VerifyReport;

const CORPUS = join(import.meta.dirname, '..', 'testdata', 'conformance');
const SEALED_DUMP = join(CORPUS, 'dump', 'history-sealed-valid');
const SEALED_EXPORT = join(CORPUS, 'export', 'history-sealed-valid.json');
const flat = (text: string) => text.replaceAll(/\s+/g, ' ');

describe('a dump on a host that cannot compute Ed25519', () => {
  it('is unverifiable, not ok, with every failure listed and counted', () => {
    const { dump } = buildHappyDump();
    const report = verifyDump(dump);
    expect(report.ok).toBe(false);
    expect(report.verdict).toBe('unverifiable');
    const total = report.vault.failureCount + report.orgAdminReads.failureCount;
    expect(report.vault.failureCodes).toEqual(['CHAIN_UNSUPPORTED_ALGORITHM']);
    expect(report.uncomputable).toEqual({ count: total, algorithms: [{ algorithm: 'Ed25519', cause: 'host' }], consequences: [], assumed: 'data-and-key-statements', anchorAlgorithms: [] });
  });

  it('pinned on its own key, is unverifiable too', () => {
    const { dump, key } = buildHappyDump();
    const report = verifyDump(dump, { trustAnchors: [pinOf(key)] });
    expect(report.keyTrust.findings).toEqual([]);
    expect(report.verdict).toBe('unverifiable');
  });

  it('with an entry checked under a key of a type this verifier cannot compute, is failed', () => {
    const { dump } = buildHappyDump();
    const mixed = cloneDump(dump);
    const x25519 = generateKeyPairSync('x25519').publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    mixed.signingKeys.push({ ...mixed.signingKeys[0]!, key_id: 'ab'.repeat(8), public_key: x25519, algorithm: 'X25519' });
    mixed.vaultEntries[1]!.signing_key_id = 'ab'.repeat(8);
    const report = verifyDump(mixed);
    expect(report.uncomputable.algorithms).toEqual([{ algorithm: 'Ed25519', cause: 'host' }, { algorithm: null, cause: 'build' }]);
    expect(report.verdict).toBe('failed');
  });

  it('with a key of a type this verifier cannot compute that checks nothing, is unverifiable: that key changes no outcome', () => {
    const { dump } = buildHappyDump();
    const mixed = cloneDump(dump);
    const x25519 = generateKeyPairSync('x25519').publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    mixed.signingKeys.push({ ...mixed.signingKeys[0]!, key_id: 'ab'.repeat(8), public_key: x25519, algorithm: 'X25519' });
    expect(verifyDump(mixed).verdict).toBe('unverifiable');
  });

  it('with one entry altered beside them, is failed', () => {
    const { dump } = buildHappyDump();
    const altered = cloneDump(dump);
    altered.vaultEntries[1]!.payload_hash = 'cc'.repeat(32);
    const report = verifyDump(altered);
    expect(report.vault.failureCodes).toContain('CHAIN_UNSUPPORTED_ALGORITHM');
    expect(report.verdict).toBe('failed');
  });

  it('reads COULD NOT VERIFY, exit 4, in text and JSON, on the corpus dump of an Ed25519 history', () => {
    const text = runCli([SEALED_DUMP]);
    expect(text.exitCode).toBe(EXIT_UNVERIFIABLE);
    expect(text.exitCode).toBe(4);
    expect(text.stdout).toMatch(/^\[COULD NOT VERIFY\] AGLedger offline verification \(dump\)/);
    expect(text.stdout).not.toContain('[FAIL]');
    expect(text.stdout).toContain('[CHAIN_UNSUPPORTED_ALGORITHM]');
    const json = JSON.parse(runCli([SEALED_DUMP, '-f', 'json']).stdout) as VerifyReport;
    expect(json.verdict).toBe('unverifiable');
    expect(json.ok).toBe(false);
    expect(json.uncomputable.algorithms).toEqual([{ algorithm: 'Ed25519', cause: 'host' }]);
    expect(flat(text.stdout)).toContain(unverifiableDetail(json.uncomputable));
  });
});

describe('an /audit-export on a host that cannot compute Ed25519', () => {
  it('reads COULD NOT VERIFY, exit 4, in text and JSON', () => {
    const text = runCli([SEALED_EXPORT]);
    expect(text.exitCode).toBe(EXIT_UNVERIFIABLE);
    expect(text.stdout).toMatch(/^\[COULD NOT VERIFY\] AGLedger offline verification \(audit-export\)/);
    // Unpinned: the key statements this host could not check were assumed, so
    // the headline claims nothing about what was found, and names the ways out.
    expect(flat(text.stdout)).toContain('No trust anchor this host can use was given');
    expect(flat(text.stdout)).toContain('No signature here was verified under an established key: the record is neither verified nor refuted, and this is not a pass.');
    expect(flat(text.stdout)).toContain("pin the Server's current key of an algorithm this host computes (confirm it with the Server's operator), or re-run the verification on a host whose runtime computes Ed25519");
    expect(flat(text.stdout)).not.toMatch(/Nothing was found wrong|with them verified, nothing fails/);
    expect(text.stdout).toMatch(/broken at pos \d+: \[CHAIN_UNSUPPORTED_ALGORITHM\]/);
    const json = JSON.parse(runCli([SEALED_EXPORT, '-f', 'json']).stdout) as { verdict: string; valid: boolean; uncomputable: { count: number } };
    expect(json.verdict).toBe('unverifiable');
    expect(json.valid).toBe(false);
    expect(json.uncomputable.count).toBeGreaterThan(0);
  });

  it('pinned on a key the Ed25519 key handed over to, it fails when the pin does not reach that key', () => {
    // The ML-DSA pin alone does not reach the Ed25519 key in this vector (a
    // forced closure cut it off), which fails on any host: a real failure
    // beside the uncomputed ones keeps the verdict failed.
    const r = runCli([SEALED_EXPORT, '--trust-anchor', 'sha256:59a2127aa1d5562d8aee04500c773b6262586c9e32534a85f103922f600b4590']);
    expect(r.exitCode).toBe(EXIT_VERIFICATION_FAILED);
    expect(r.stdout).toMatch(/^\[FAIL\]/);
  });

  it('--help documents exit 4', () => {
    const help = runCli(['--help']).stdout;
    expect(help).toMatch(/ 4 {2}COULD NOT VERIFY: the input was read, this host refused to compute/);
    expect(flat(help)).toContain('it would be valid if the checks this host refused had verified');
    expect(flat(help)).toContain('a check under a key of a type this verifier cannot compute, which the input alone asserts');
  });
});
