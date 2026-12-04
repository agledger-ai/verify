import { describe, it, expect, vi } from 'vitest';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/**
 * A host whose OpenSSL FIPS provider is active (getFips() 1, EdDSA verify()
 * throws). A run that would be valid had the checks this host refused
 * verified is COULD NOT VERIFY, exit 4, under every pin, with the findings
 * that follow from those checks listed and marked; anything else failing is
 * FAIL, exit 1, and names its real break.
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

// Counts the counterfactual reruns, so a test can show one ran.
const reruns = vi.hoisted(() => ({ count: 0 }));
vi.mock('@agledger/verify-core', async () => {
  const actual = await vi.importActual<typeof import('@agledger/verify-core')>('@agledger/verify-core');
  return {
    ...actual,
    verifyAsIfHostComputed: <T>(run: () => T): T => {
      reruns.count++;
      return actual.verifyAsIfHostComputed(run);
    },
  };
});

const { generateKeyPairSync } = await import('node:crypto');
const { runCli, formatDumpReportText, EXIT_UNVERIFIABLE, EXIT_VERIFICATION_FAILED } = await import('../src/cli.js');
const { verifyDump } = await import('../src/dump-verifier.js');
const { buildHappyDump, buildKeyStatement, generateKey, pinOf, signingKeyDump } = await import('./fixtures.js');
type VerifyReport = import('../src/types.js').VerifyReport;

// A Server that moved from Ed25519 to ES384: its Ed25519 history (with the
// closure the ES384 key signed for the Ed25519 key), and ES384 entries written
// after that key retired. pins.json names each file's two vault keys.
const DIR = join(import.meta.dirname, 'fixtures', 'es384-successor');
const PINS = JSON.parse(readFileSync(join(DIR, 'pins.json'), 'utf8')) as Record<string, { ed25519: string; es384: string }>;
const flat = (text: string) => text.replaceAll(/\s+/g, ' ');
const pinArgs = (pins: string[]) => pins.flatMap((p) => ['--trust-anchor', p]);
const write = (data: unknown): string => {
  const file = join(mkdtempSync(join(tmpdir(), 'es384-successor-')), 'export.json');
  writeFileSync(file, JSON.stringify(data));
  return file;
};

describe('an export from a Server that moved from Ed25519 to ES384', () => {
  for (const [name, pins] of Object.entries(PINS)) {
    const file = join(DIR, name);
    // The ES384 entries verify on this host: with a pin that reaches the
    // ES384 key they pass as they would anywhere.
    const es384Entries = name === 'es384-entries.json';
    for (const [label, anchors, verdict, code] of [
      ['no pin', [], es384Entries ? 'unanchored' : 'unverifiable', es384Entries ? 0 : EXIT_UNVERIFIABLE],
      ['the ES384 pin', [pins.es384], es384Entries ? 'trusted' : 'unverifiable', es384Entries ? 0 : EXIT_UNVERIFIABLE],
      ['the Ed25519 pin alone', [pins.ed25519], 'unverifiable', EXIT_UNVERIFIABLE],
      ['both pins', [pins.ed25519, pins.es384], es384Entries ? 'trusted' : 'unverifiable', es384Entries ? 0 : EXIT_UNVERIFIABLE],
    ] as const) {
      it(`${name}, ${label}: ${verdict}, exit ${code}`, () => {
        const json = runCli([file, ...pinArgs([...anchors]), '-f', 'json']);
        expect(json.exitCode).toBe(code);
        expect((JSON.parse(json.stdout) as { verdict: string }).verdict).toBe(verdict);
      });
    }

    it(`${name}, the Ed25519 pin alone: the findings that follow from the refused checks are listed, marked, and the headline says so`, () => {
      const text = runCli([file, ...pinArgs([pins.ed25519])]);
      expect(text.exitCode).toBe(EXIT_UNVERIFIABLE);
      expect(text.stdout).toMatch(/^\[COULD NOT VERIFY\]/);
      expect(flat(text.stdout)).toMatch(/The other findings listed \(.*KEY_CLOSURE_INVALID.*\) follow from those checks: with them verified, nothing fails\./);
      expect(text.stdout).toMatch(/findings {4}: \d+ \(each follows from the checks this host could not compute, as the headline says; not evidence of tampering\)/);
      expect(text.stdout).not.toContain('[FAIL]');
    });

    it(`${name}, the Ed25519 pin alone, one entry hash altered: FAIL, exit 1, and broken at is not a could-not-compute`, () => {
      const exp = JSON.parse(readFileSync(file, 'utf8')) as { entries: Array<{ chainPosition: number; integrity: { payloadHash: string } }> };
      exp.entries[1]!.integrity.payloadHash = 'cc'.repeat(32);
      const altered = write(exp);
      const text = runCli([altered, ...pinArgs([pins.ed25519])]);
      expect(text.exitCode).toBe(EXIT_VERIFICATION_FAILED);
      expect(text.stdout).toMatch(/^\[FAIL\]/);
      expect(text.stdout).not.toContain('Nothing was found wrong');
      const json = JSON.parse(runCli([altered, ...pinArgs([pins.ed25519]), '-f', 'json']).stdout) as { verdict: string; brokenAt: { code: string }; entries: Array<{ code?: string }> };
      expect(json.verdict).toBe('failed');
      expect(json.brokenAt.code).not.toBe('CHAIN_UNSUPPORTED_ALGORITHM');
      expect(json.entries.map((e) => e.code)).toContain('CHAIN_HASH_MISMATCH');
    });

    it(`${name}, the key its entries are signed under swapped for one this verifier cannot compute: FAIL, exit 1`, () => {
      const exp = JSON.parse(readFileSync(file, 'utf8')) as { exportMetadata: { signingPublicKeys: Record<string, string> }; entries: Array<{ integrity: { signingKeyId: string } }> };
      exp.exportMetadata.signingPublicKeys[exp.entries[0]!.integrity.signingKeyId] = generateKeyPairSync('x25519').publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
      expect(runCli([write(exp), ...pinArgs([pins.ed25519])]).exitCode).toBe(EXIT_VERIFICATION_FAILED);
    });
  }

  it('a failed export names its real break and sums up the uncomputed checks beside it, ES384 pin', () => {
    const pins = PINS['ed25519-history.json']!;
    const exp = JSON.parse(readFileSync(join(DIR, 'ed25519-history.json'), 'utf8')) as { entries: Array<{ chainPosition: number; integrity: { payloadHash: string } }> };
    exp.entries[2]!.integrity.payloadHash = 'cc'.repeat(32);
    const text = runCli([write(exp), ...pinArgs([pins.es384])]);
    expect(text.exitCode).toBe(EXIT_VERIFICATION_FAILED);
    expect(text.stdout).toContain(`broken at pos ${exp.entries[2]!.chainPosition}: [CHAIN_HASH_MISMATCH]`);
    expect(flat(text.stdout)).toMatch(/Beside that, \d+ signature checks under Ed25519 could not be computed on this host \(CHAIN_UNSUPPORTED_ALGORITHM\): not checked here, so neither verified nor refuted\./);
  });
});

/** An Ed25519 key handed over to another Ed25519 key, every edge signed. */
function rotated() {
  const { dump, key: k1 } = buildHappyDump();
  const k2 = generateKey();
  dump.signingKeys = [
    signingKeyDump(k1, { activatedAt: '2026-01-01T00:00:00.000Z', retiredAt: '2026-06-01T00:00:00.000Z', status: 'retired' }),
    signingKeyDump(k2, { activatedAt: '2026-06-01T00:00:00.000Z' }),
  ];
  dump.keyStatements = [
    buildKeyStatement('genesis', k1, { signers: [k1], activatedAt: '2026-01-01T00:00:00.000000Z', createdAt: '2026-01-01T00:00:00.000000Z' }),
    buildKeyStatement('succession', k2, { endorser: k1, signers: [k1, k2], activatedAt: '2026-06-01T00:00:00.000000Z', createdAt: '2026-06-01T00:00:00.000000Z' }),
    buildKeyStatement('closure', k1, { endorser: k2, signers: [k2], activatedAt: '2026-01-01T00:00:00.000000Z', retiredAt: '2026-06-01T00:00:00.000000Z', createdAt: '2026-06-01T00:00:01.000000Z' }),
  ];
  return { dump, k1, k2 };
}

describe('a dump whose key statements this host cannot compute', () => {
  it('is unverifiable under each pin, and counts the refused statements', () => {
    const { dump, k1, k2 } = rotated();
    for (const anchors of [[], [pinOf(k1)], [pinOf(k2)], [pinOf(k1), pinOf(k2)]]) {
      const report: VerifyReport = verifyDump(dump, anchors.length > 0 ? { trustAnchors: anchors } : {});
      expect(report.verdict).toBe('unverifiable');
      expect(report.ok).toBe(false);
    }
    const before = reruns.count;
    const pinned = verifyDump(dump, { trustAnchors: [pinOf(k1)] });
    expect(reruns.count).toBe(before + 1);
    expect(pinned.uncomputable.count).toBeGreaterThan(pinned.vault.uncomputableCount + pinned.orgAdminReads.uncomputableCount);
  });

  it('with an entry altered, is failed and names that entry as broken at, ahead of the uncomputed checks', () => {
    const { dump, k1 } = rotated();
    dump.vaultEntries[2]!.payload_hash = 'cc'.repeat(32);
    const report = verifyDump(dump, { trustAnchors: [pinOf(k1)] });
    expect(report.verdict).toBe('failed');
    expect(report.vault.failures[0]?.code).toBe('CHAIN_UNSUPPORTED_ALGORITHM');
    expect(report.brokenAt?.code).toBe('CHAIN_HASH_MISMATCH');
    // The message already says where; the line does not say it twice.
    const line = formatDumpReportText(report).split('\n').find((l) => l.startsWith('  broken at: '));
    expect(line).toMatch(/^ {2}broken at: \[CHAIN_HASH_MISMATCH\] Record \S+ pos \d+: /);
    expect(line?.match(/ pos \d+: /g)).toHaveLength(1);
  });
});
