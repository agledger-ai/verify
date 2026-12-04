import { describe, it, expect, vi } from 'vitest';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runCli, EXIT_VERIFICATION_FAILED } from '../src/cli.js';
import { verifyDump } from '../src/dump-verifier.js';
import { buildHappyDump, cloneDump, pinOf } from './fixtures.js';
import { DEFAULT_FILENAMES } from '../src/loader.js';
import type { VerifyReport } from '../src/types.js';

/**
 * On a host that computes every algorithm this verifier supports, nothing in
 * the input reaches COULD NOT VERIFY: a key of a type the verifier cannot
 * compute is asserted by the input alone, so swapping one in for the real key
 * cannot move a tampered input off FAIL, exit 1.
 */
const CORPUS = join(import.meta.dirname, '..', 'testdata', 'conformance');

// Counts the counterfactual reruns the dump verifier starts, which a host that
// computes every algorithm must never see.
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

const foreignKey = (type: 'x25519' | 'rsa'): string =>
  (type === 'rsa' ? generateKeyPairSync('rsa', { modulusLength: 2048 }) : generateKeyPairSync('x25519'))
    .publicKey.export({ type: 'spki', format: 'der' }).toString('base64');

/** The envelope's last signature bit flipped, with the hash that names it recomputed. */
function flipSignature(coseSign1: string): { coseSign1: string; hash: string } {
  const raw = Buffer.from(coseSign1, 'base64');
  raw[raw.length - 1] = raw.at(-1)! ^ 0x01;
  return { coseSign1: raw.toString('base64'), hash: createHash('sha256').update(raw).digest('hex') };
}

describe('a tampered input whose key is swapped for one this verifier cannot compute, unpinned', () => {
  for (const type of ['x25519', 'rsa'] as const) {
    it(`an export with a ${type} key reads FAIL, exit 1`, () => {
      const exp = JSON.parse(readFileSync(join(CORPUS, 'export', 'valid.json'), 'utf8')) as {
        exportMetadata: Record<string, unknown>;
        entries: Array<{ integrity: { coseSign1: string; payloadHash: string } }>;
      };
      const last = exp.entries.at(-1)!;
      const flipped = flipSignature(last.integrity.coseSign1);
      last.integrity.coseSign1 = flipped.coseSign1;
      last.integrity.payloadHash = flipped.hash;
      delete exp.exportMetadata.checkpointEvidence;
      const dir = mkdtempSync(join(tmpdir(), 'swapped-'));
      const tampered = join(dir, 'tampered.json');
      writeFileSync(tampered, JSON.stringify(exp));
      expect(runCli([tampered, '-f', 'json']).exitCode).toBe(EXIT_VERIFICATION_FAILED);

      const spki = foreignKey(type);
      const keys = exp.exportMetadata.signingPublicKeys as Record<string, string>;
      for (const kid of Object.keys(keys)) keys[kid] = spki;
      if (typeof exp.exportMetadata.signingPublicKey === 'string') exp.exportMetadata.signingPublicKey = spki;
      const swapped = join(dir, 'swapped.json');
      writeFileSync(swapped, JSON.stringify(exp));
      const json = runCli([swapped, '-f', 'json']);
      expect(json.exitCode).toBe(EXIT_VERIFICATION_FAILED);
      const result = JSON.parse(json.stdout) as { verdict: string; uncomputable: { algorithms: Array<{ cause: string }> } };
      expect(result.verdict).toBe('failed');
      expect(result.uncomputable.algorithms.every((a) => a.cause === 'build')).toBe(true);
      const text = runCli([swapped]);
      expect(text.exitCode).toBe(1);
      expect(text.stdout).toMatch(/^\[FAIL\]/);
      expect(text.stdout).not.toContain('Nothing was found wrong');
    });

    it(`a dump with a ${type} key reads FAIL, exit 1`, () => {
      const { dump } = buildHappyDump();
      const altered = cloneDump(dump);
      const last = altered.vaultEntries[2]!;
      const flipped = flipSignature(last.cose_sign1);
      last.cose_sign1 = flipped.coseSign1;
      last.payload_hash = flipped.hash;
      altered.signingKeys[0]!.public_key = foreignKey(type);
      const report: VerifyReport = verifyDump(altered);
      expect(report.vault.failureCodes).toEqual(['CHAIN_UNSUPPORTED_ALGORITHM']);
      expect(report.keyTrust.findings).toEqual([]);
      expect(report.uncomputable.algorithms).toEqual([{ algorithm: null, cause: 'build' }]);
      expect(report.verdict).toBe('failed');

      const dir = mkdtempSync(join(tmpdir(), 'swapped-dump-'));
      const rows: Record<keyof typeof DEFAULT_FILENAMES, unknown[]> = {
        vaultEntries: altered.vaultEntries,
        vaultCheckpoints: altered.vaultCheckpoints,
        signingKeys: altered.signingKeys,
        keyStatements: altered.keyStatements,
        orgAdminReads: altered.orgAdminReads,
        orgAdminReadsCheckpoints: altered.orgAdminReadsCheckpoints,
      };
      for (const [key, filename] of Object.entries(DEFAULT_FILENAMES) as Array<[keyof typeof DEFAULT_FILENAMES, string]>) {
        writeFileSync(join(dir, filename), rows[key].map((r) => `${JSON.stringify(r)}\n`).join(''));
      }
      const text = runCli([dir]);
      expect(text.exitCode).toBe(EXIT_VERIFICATION_FAILED);
      expect(text.stdout).toMatch(/^\[FAIL\]/);
      expect(text.stdout).not.toContain('Nothing was found wrong');
    });
  }
});

describe('on a host that computes every algorithm this verifier supports', () => {
  const DIR = join(import.meta.dirname, 'fixtures', 'es384-successor');
  const PINS = JSON.parse(readFileSync(join(DIR, 'pins.json'), 'utf8')) as Record<string, { ed25519: string; es384: string }>;

  it('an export from a Server that moved from Ed25519 to ES384 passes under each pin', () => {
    for (const [name, pins] of Object.entries(PINS)) {
      expect(runCli([join(DIR, name)]).exitCode).toBe(0);
      for (const anchors of [[pins.ed25519], [pins.es384], [pins.ed25519, pins.es384]]) {
        const r = runCli([join(DIR, name), ...anchors.flatMap((a) => ['--trust-anchor', a]), '-f', 'json']);
        expect(r.exitCode).toBe(0);
        expect((JSON.parse(r.stdout) as { verdict: string }).verdict).toBe('trusted');
      }
    }
  });

  it('a dump, pinned or not, altered or not, starts no counterfactual rerun', () => {
    reruns.count = 0;
    const { dump, key } = buildHappyDump();
    expect(verifyDump(dump).verdict).toBe('unanchored');
    const altered = cloneDump(dump);
    altered.vaultEntries[1]!.payload_hash = 'cc'.repeat(32);
    expect(verifyDump(altered).verdict).toBe('failed');
    expect(verifyDump(altered, { trustAnchors: [pinOf(key)] }).verdict).toBe('failed');
    expect(reruns.count).toBe(0);
  });
});

describe('on a host that computes every algorithm, forgeries of a Server that moved to ES384', () => {
  const FORGED = join(import.meta.dirname, 'fixtures', 'es384-forgeries');
  const PINS = JSON.parse(readFileSync(join(FORGED, 'pins.json'), 'utf8')) as { es384: string; ed25519: string; rows: Record<string, string> };

  it('read failed under every pin, the genuine record and dump read trusted, and no rerun starts', async () => {
    const { es384Dump } = await import('./fixtures.js');
    reruns.count = 0;
    expect(runCli([join(FORGED, 'genuine.json'), '--trust-anchor', PINS.es384]).exitCode).toBe(0);
    for (const file of Object.keys(PINS.rows)) {
      for (const anchors of [[PINS.es384], [PINS.ed25519, PINS.es384], [PINS.ed25519]]) {
        expect(runCli([join(FORGED, file), ...anchors.flatMap((a) => ['--trust-anchor', a])]).exitCode).toBe(1);
      }
    }
    const genuine = es384Dump(false);
    expect(verifyDump(genuine.dump, { trustAnchors: [pinOf(genuine.k2)] }).verdict).toBe('trusted');
    const forged = es384Dump(true);
    for (const anchors of [[pinOf(forged.k2)], [pinOf(forged.k1), pinOf(forged.k2)], [pinOf(forged.k1)]]) {
      expect(verifyDump(forged.dump, { trustAnchors: anchors }).verdict).toBe('failed');
    }
    expect(reruns.count).toBe(0);
  });
});
