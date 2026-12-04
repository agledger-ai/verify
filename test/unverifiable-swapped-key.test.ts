import { describe, it, expect } from 'vitest';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runCli, EXIT_VERIFICATION_FAILED } from '../src/cli.js';
import { verifyDump } from '../src/dump-verifier.js';
import { buildHappyDump, cloneDump } from './fixtures.js';
import { DEFAULT_FILENAMES } from '../src/loader.js';
import type { VerifyReport } from '../src/types.js';

/**
 * On a host that computes every algorithm this verifier supports, nothing in
 * the input reaches COULD NOT VERIFY: a key of a type the verifier cannot
 * compute is asserted by the input alone, so swapping one in for the real key
 * cannot move a tampered input off FAIL, exit 1.
 */
const CORPUS = join(import.meta.dirname, '..', 'testdata', 'conformance');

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
