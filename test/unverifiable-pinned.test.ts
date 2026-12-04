import { describe, it, expect, vi } from 'vitest';
import { decode as cborDecode, encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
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
    verifyAsIfHostComputed: <T>(run: () => T, options?: { statements: boolean }): T => {
      reruns.count++;
      return actual.verifyAsIfHostComputed(run, options);
    },
  };
});

const { createHash, generateKeyPairSync } = await import('node:crypto');
const { runCli, formatDumpReportText, EXIT_UNVERIFIABLE, EXIT_VERIFICATION_FAILED } = await import('../src/cli.js');
const { verifyDump } = await import('../src/dump-verifier.js');
const { buildHappyDump, buildKeyStatement, ed25519HistoryDump, es384Dump, generateKey, pinOf, signingKeyDump } = await import('./fixtures.js');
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
    // Under the ES384 pin alone, one this host computes, the ES384 key reaches
    // the Ed25519 key through its own half of the succession, which this host
    // computed: only the Ed25519 entry signatures are assumed.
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

    if (!es384Entries) {
      it(`${name}, the ES384 pin alone: COULD NOT VERIFY with only data signatures assumed, and the data-only sentence`, () => {
        const text = runCli([file, ...pinArgs([pins.es384])]);
        expect(text.exitCode).toBe(EXIT_UNVERIFIABLE);
        expect(text.stdout).toMatch(/^\[COULD NOT VERIFY\]/);
        expect(flat(text.stdout)).toContain('Every key a signature here was checked under was trusted through signatures this host computed; only signatures over data were left unchecked.');
        const json = JSON.parse(runCli([file, ...pinArgs([pins.es384]), '-f', 'json']).stdout) as { uncomputable: { assumed: string } };
        expect(json.uncomputable.assumed).toBe('data');
      });
    }

    it(`${name}, the Ed25519 pin alone: the findings that follow from the refused checks are listed, marked, and the headline says so`, () => {
      const text = runCli([file, ...pinArgs([pins.ed25519])]);
      expect(text.exitCode).toBe(EXIT_UNVERIFIABLE);
      expect(text.stdout).toMatch(/^\[COULD NOT VERIFY\]/);
      // The Ed25519 pin is not one this host can use: every key statement was
      // assumed, so the text says only what is true and names the ways out.
      expect(flat(text.stdout)).toContain('The trust anchor given is an Ed25519 key, which this host cannot use');
      expect(flat(text.stdout)).toMatch(/The other findings listed \(.*KEY_CLOSURE_INVALID.*\) rest on key statements this host could not check\./);
      expect(flat(text.stdout)).toContain("pin the Server's current key of an algorithm this host computes (confirm it with the Server's operator), or re-run the verification on a host whose runtime computes Ed25519");
      expect(flat(text.stdout)).not.toMatch(/Nothing was found wrong|with them verified, nothing fails/);
      expect(text.stdout).toMatch(/findings {4}: \d+ \(each rests on key statements this host could not check, as the headline says\)/);
      const json = JSON.parse(runCli([file, ...pinArgs([pins.ed25519]), '-f', 'json']).stdout) as { uncomputable: { assumed: string; anchorAlgorithms: string[] } };
      expect(json.uncomputable).toMatchObject({ assumed: 'data-and-key-statements', anchorAlgorithms: ['Ed25519'] });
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

// A Server that moved from Ed25519 to ES384 and writes under ES384 (the
// genuine record), and what database access alone makes of it: entries
// re-signed under an attacker's own ES384 key, most with a forged succession
// whose Ed25519 endorsement is 64 random bytes.
const FORGED = join(import.meta.dirname, 'fixtures', 'es384-forgeries');
const FORGED_PINS = JSON.parse(readFileSync(join(FORGED, 'pins.json'), 'utf8')) as { es384: string; ed25519: string; attacker: string; rows: Record<string, string> };

describe('forgeries under a trust anchor this host computes', () => {
  it('the genuine record reads PASS, exit 0, under the ES384 pin and both pins', () => {
    for (const anchors of [[FORGED_PINS.es384], [FORGED_PINS.ed25519, FORGED_PINS.es384]]) {
      expect(runCli([join(FORGED, 'genuine.json'), ...pinArgs(anchors)]).exitCode).toBe(0);
    }
  });

  for (const [file, label] of Object.entries(FORGED_PINS.rows)) {
    it(`${label}: FAIL, exit 1, under the ES384 pin and both pins, naming a failure that is not a could-not-compute`, () => {
      for (const anchors of [[FORGED_PINS.es384], [FORGED_PINS.ed25519, FORGED_PINS.es384]]) {
        const json = runCli([join(FORGED, file), ...pinArgs(anchors), '-f', 'json']);
        expect(json.exitCode).toBe(EXIT_VERIFICATION_FAILED);
        const r = JSON.parse(json.stdout) as { verdict: string; brokenAt: { code: string } };
        expect(r.verdict).toBe('failed');
        expect(r.brokenAt.code).not.toBe('CHAIN_UNSUPPORTED_ALGORITHM');
        const text = runCli([join(FORGED, file), ...pinArgs(anchors)]);
        expect(text.stdout).toMatch(/^\[FAIL\]/);
        expect(text.stdout).not.toContain('not evidence of tampering');
      }
    });
  }
});

describe('a history with two Ed25519 keys before ES384 (Ed1 to Ed2 to ES384), under the ES384 pin', () => {
  const TWO = join(import.meta.dirname, 'fixtures', 'es384-two-ed25519-keys');
  const two = JSON.parse(readFileSync(join(TWO, 'pins.json'), 'utf8')) as { es384: string; ed1: string; ed2: string };

  it('is FAIL, exit 1: Ed1 signs an entry and is reached from Ed2 only through the half this host refused, and the report names it', () => {
    const r = runCli([join(TWO, 'export.json'), ...pinArgs([two.es384])]);
    expect(r.exitCode).toBe(EXIT_VERIFICATION_FAILED);
    expect(r.stdout).toMatch(new RegExp(`broken at pos 0: \\[KEY_STATEMENT_INVALID\\] ${two.ed2} is reached through a trusted key's signature, and its admission is a succession signed by ${two.ed1}`));
    expect(r.stdout).toMatch(new RegExp(`undecided {3}: .*${two.ed1}`));
  });

  it('with Ed1 pinned beside the ES384 key, is COULD NOT VERIFY, exit 4, with only data signatures assumed', () => {
    const exp = JSON.parse(readFileSync(join(TWO, 'export.json'), 'utf8')) as { exportMetadata: { signingPublicKeys: Record<string, string> } };
    const ed1Pin = `sha256:${createHash('sha256').update(Buffer.from(exp.exportMetadata.signingPublicKeys[two.ed1]!, 'base64')).digest('hex')}`;
    const r = runCli([join(TWO, 'export.json'), ...pinArgs([two.es384, ed1Pin]), '-f', 'json']);
    expect(r.exitCode).toBe(EXIT_UNVERIFIABLE);
    expect((JSON.parse(r.stdout) as { uncomputable: { assumed: string } }).uncomputable.assumed).toBe('data');
  });
});

describe('a dump from a Server that moved to ES384, on a host that refuses Ed25519', () => {
  it('its Ed25519 history is COULD NOT VERIFY under the ES384 pin alone, with only data signatures assumed', () => {
    const h = ed25519HistoryDump();
    const report = verifyDump(h.dump, { trustAnchors: [pinOf(h.es384)] });
    expect(report.verdict).toBe('unverifiable');
    expect(report.uncomputable).toMatchObject({ assumed: 'data', consequences: [] });
    expect(flat(formatDumpReportText(report))).toContain('only signatures over data were left unchecked');
  });

  it('a two-Ed25519-key history whose first key signs no row is COULD NOT VERIFY under the ES384 pin, the admission finding following from the refused checks', () => {
    const h = ed25519HistoryDump(2);
    const report = verifyDump(h.dump, { trustAnchors: [pinOf(h.es384)] });
    expect(report.verdict).toBe('unverifiable');
    expect(report.uncomputable).toMatchObject({ assumed: 'data', consequences: ['KEY_STATEMENT_INVALID'] });
  });

  for (const [label, half] of [['a wrong', 'wrong'], ['a zero', new Uint8Array(96)], ['a random 96-byte', new Uint8Array(96).fill(9)]] as const) {
    it(`the attacker key admitted by the pinned key, with ${label} pinned half, is failed under the ES384 pin and both pins`, () => {
      const { dump, k1, k2 } = es384Dump(half);
      for (const anchors of [[pinOf(k2)], [pinOf(k1), pinOf(k2)]]) {
        const report = verifyDump(dump, { trustAnchors: anchors });
        expect(report.verdict).toBe('failed');
        expect(report.brokenAt?.code).not.toBe('CHAIN_UNSUPPORTED_ALGORITHM');
      }
    });
  }

  it('the genuine dump passes under the ES384 pin and both pins', () => {
    const { dump, k1, k2 } = es384Dump(false);
    expect(verifyDump(dump, { trustAnchors: [pinOf(k2)] }).verdict).toBe('trusted');
    expect(verifyDump(dump, { trustAnchors: [pinOf(k1), pinOf(k2)] }).verdict).toBe('trusted');
  });

  it('with a forged key row and statements, is failed under the ES384 pin and both pins', () => {
    const { dump, k1, k2 } = es384Dump(true);
    for (const anchors of [[pinOf(k2)], [pinOf(k1), pinOf(k2)]]) {
      const before = reruns.count;
      const report = verifyDump(dump, { trustAnchors: anchors });
      expect(report.verdict).toBe('failed');
      expect(report.brokenAt?.code).toBe('CHAIN_SIGNING_KEY_UNANCHORED');
      expect(reruns.count).toBeLessThanOrEqual(before + 1);
    }
  });

  it('with the Ed25519 pin alone, which this host cannot use, the genuine dump reads COULD NOT VERIFY with every key statement assumed, and says so', () => {
    const { dump, k1 } = es384Dump(false);
    const report = verifyDump(dump, { trustAnchors: [pinOf(k1)] });
    expect(report.verdict).toBe('unverifiable');
    expect(report.uncomputable).toMatchObject({ assumed: 'data-and-key-statements', anchorAlgorithms: ['Ed25519'] });
    const text = flat(formatDumpReportText(report));
    expect(text).toContain('The trust anchor given is an Ed25519 key, which this host cannot use');
    expect(text).toContain("pin the Server's current key of an algorithm this host computes (confirm it with the Server's operator), or re-run the verification on a host whose runtime computes Ed25519");
    expect(text).not.toMatch(/Nothing was found wrong|with them verified, nothing fails/);
  });
});

/** The Ed25519 history with its last entry's signature replaced and its hash recomputed. */
function lastSignedWith(signature: Uint8Array): string {
  const exp = JSON.parse(readFileSync(join(DIR, 'ed25519-history.json'), 'utf8')) as { entries: Array<{ integrity: { coseSign1: string; payloadHash: string } }> };
  const e = exp.entries.at(-1)!;
  const [prot, unprot, payload] = cborDecode(Buffer.from(e.integrity.coseSign1, 'base64').subarray(1), { useMaps: true }) as [Uint8Array, unknown, Uint8Array];
  const envelope = Buffer.concat([Buffer.from([0xd2]), Buffer.from(cborEncode([prot, unprot, payload, signature], rfc8949EncodeOptions))]);
  e.integrity.coseSign1 = envelope.toString('base64');
  e.integrity.payloadHash = createHash('sha256').update(envelope).digest('hex');
  return write(exp);
}

describe('checks that need no computation read the same on a host that refuses Ed25519', () => {
  it('an all-zero signature is FAIL, exit 1, broken at that entry with a named failure', () => {
    const r = runCli([lastSignedWith(new Uint8Array(64))]);
    expect(r.exitCode).toBe(EXIT_VERIFICATION_FAILED);
    expect(r.stdout).toMatch(/broken at pos 3: \[CHAIN_SIGNATURE_INVALID\]/);
  });

  for (const length of [0, 10, 63, 65, 200]) {
    it(`a ${length}-byte signature is FAIL, exit 1, CHAIN_SIGNATURE_INVALID`, () => {
      const r = runCli([lastSignedWith(new Uint8Array(length).fill(7)), '-f', 'json']);
      expect(r.exitCode).toBe(EXIT_VERIFICATION_FAILED);
      expect((JSON.parse(r.stdout) as { brokenAt: { code: string } }).brokenAt.code).toBe('CHAIN_SIGNATURE_INVALID');
    });
  }
});

// The FIPS-route dump rows under this file's verify() refusal.
const { fipsRouteDumpProperty } = await import('./fips-route-dump-property.js');
fipsRouteDumpProperty(verifyDump);

// Every dump fixture under this file's verify() refusal.
const { loadDump: loadDumpDir } = await import('../src/loader.js');
const { dumpCorpusProperty } = await import('./dump-corpus-property.js');
dumpCorpusProperty(verifyDump, loadDumpDir);
