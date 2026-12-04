import { describe, expect, it } from 'vitest';
import type { verifyDump as VerifyDump } from '../src/dump-verifier.js';
import { cloneDump, fipsRouteDumpRows } from './fixtures.js';

/**
 * The FIPS route as a dump, every pin setting, on a host that refuses
 * Ed25519 however the mock around the caller refuses it: a failed report
 * names a break that is not a could-not-compute; a row whose signature is the
 * all-zero sentinel or the wrong length reads CHAIN_SIGNATURE_INVALID, and a
 * row written after its key retired CHAIN_KEY_EXPIRED, whatever this host
 * can compute; no row reads trusted or unanchored under the ES384 pin.
 */
export function fipsRouteDumpProperty(verify: typeof VerifyDump): void {
  const { pins, genuine, rows } = fipsRouteDumpRows();
  const settings: Array<[string, string[]]> = [['no pin', []], ['the Ed25519 pin', [pins.ed]], ['the ES384 pin', [pins.es]], ['both pins', [pins.ed, pins.es]]];
  describe('the FIPS route as a dump, every pin setting', () => {
    it('the genuine dump reads unverifiable, with only data signatures assumed under the ES384 pin', () => {
      const r = verify(cloneDump(genuine), { trustAnchors: [pins.es] });
      expect(r.verdict).toBe('unverifiable');
      expect(r.uncomputable.assumed).toBe('data');
    });
    it('under a pin that names no key here, the genuine dump reads as it does with no pin', () => {
      const other = `sha256:${'1b'.repeat(32)}`;
      expect(verify(cloneDump(genuine), {}).verdict).toBe('unverifiable');
      const r = verify(cloneDump(genuine), { trustAnchors: [other] });
      expect(r.verdict).toBe('unverifiable');
      expect(r.uncomputable).toMatchObject({ assumed: 'data-and-key-statements', anchorAlgorithms: [], pinUnmet: true });
      const beside = verify(cloneDump(genuine), { trustAnchors: [other, pins.es] });
      expect(beside.verdict).toBe('unverifiable');
      expect(beside.uncomputable.assumed).toBe('data');
    });
    for (const [name, dump] of Object.entries(rows)) {
      it(`${name}, under a pin that names no key here, is never trusted or unanchored and fails where it fails with no pin`, () => {
        const other = `sha256:${'1b'.repeat(32)}`;
        const unpinned = verify(cloneDump(dump), {});
        const r = verify(cloneDump(dump), { trustAnchors: [other] });
        expect(['trusted', 'unanchored']).not.toContain(r.verdict);
        expect(r.verdict).toBe(unpinned.verdict === 'unanchored' ? 'unanchored' : unpinned.verdict);
        if (r.verdict === 'failed') expect(r.brokenAt?.code).not.toBe('CHAIN_UNSUPPORTED_ALGORITHM');
      });
      for (const [label, anchors] of settings) {
        it(`${name}, ${label}`, () => {
          const r = verify(cloneDump(dump), anchors.length > 0 ? { trustAnchors: anchors } : {});
          if (r.verdict === 'failed') expect(r.brokenAt?.code).not.toBe('CHAIN_UNSUPPORTED_ALGORITHM');
          if (name.endsWith('signature') && !name.includes('garbage')) {
            expect(r.verdict).toBe('failed');
            expect(r.brokenAt?.code).toBe('CHAIN_SIGNATURE_INVALID');
          }
          if (name.includes('after the Ed25519 key retired') && anchors.includes(pins.es)) {
            expect(r.verdict).toBe('failed');
            expect(r.brokenAt?.code).toBe(name.startsWith('read-log') ? 'TENANT_READ_KEY_EXPIRED' : 'CHAIN_KEY_EXPIRED');
          }
          if (anchors.includes(pins.es)) expect(['trusted', 'unanchored']).not.toContain(r.verdict);
          if (name.includes('inside the window') && anchors.includes(pins.es)) expect(r.verdict).toBe('unverifiable');
        });
      }
    }
  });
}
