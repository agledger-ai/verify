import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { spkiSha256 } from '@agledger/verify-core';
import type { verifyDump as VerifyDump } from '../src/dump-verifier.js';
import type { loadDump as LoadDump } from '../src/loader.js';
import { formatDumpReportText } from '../src/cli.js';

const CONFORMANCE = join(import.meta.dirname, '..', 'testdata', 'conformance');
const FIXTURES = join(import.meta.dirname, 'fixtures');

/** Every dump directory the suite carries, with the pins its manifest gives. */
function dumpDirs(): Array<{ dir: string; anchors?: string[]; distrusted?: string[] }> {
  const manifest = JSON.parse(readFileSync(join(CONFORMANCE, 'manifest-dump.json'), 'utf8')) as {
    vectors: Array<{ file: string; options?: { trustAnchors?: string[]; distrustedKeys?: string[] } }>;
  };
  const corpus = manifest.vectors.map((v) => ({
    dir: join(CONFORMANCE, v.file),
    ...(v.options?.trustAnchors ? { anchors: v.options.trustAnchors } : {}),
    ...(v.options?.distrustedKeys ? { distrusted: v.options.distrustedKeys } : {}),
  }));
  const local: string[] = [];
  const walk = (dir: string): void => {
    if (existsSync(join(dir, 'audit_vault.ndjson'))) local.push(dir);
    for (const e of readdirSync(dir, { withFileTypes: true })) if (e.isDirectory()) walk(join(dir, e.name));
  };
  walk(FIXTURES);
  return [...corpus, ...local.map((dir) => ({ dir }))];
}

/**
 * Over every dump fixture, on a host that refuses Ed25519 however the mock
 * around the caller refuses it, unpinned, under its manifest's pins, and
 * under each key a statement admits: a failed dump names a cause that is not
 * a could-not-compute. Where the dump's own run reaches none (a read log
 * stops at its first leaf this host could not check), the rerun's first
 * break names it.
 */
export function dumpCorpusProperty(verify: typeof VerifyDump, load: typeof LoadDump): void {
  describe('every dump fixture: a failed dump names a cause that is not a could-not-compute', () => {
    for (const { dir, anchors, distrusted } of dumpDirs()) {
      it(dir.slice(dir.indexOf('/test') + 1), () => {
        const dump = load(dir);
        const admitted = new Set(dump.keyStatements.filter((s) => s.kind !== 'closure').map((s) => s.subject_key_id));
        const pins = dump.signingKeys.filter((k) => admitted.has(k.key_id)).map((k) => `sha256:${spkiSha256(k.public_key)}`);
        const settings: Array<Record<string, string[]>> = [
          {},
          ...(anchors ? [{ trustAnchors: anchors, ...(distrusted ? { distrustedKeys: distrusted } : {}) }] : []),
          ...pins.map((p) => ({ trustAnchors: [p] })),
          ...(pins.length > 1 ? [{ trustAnchors: pins }] : []),
        ];
        for (const options of settings) {
          const r = verify(dump, options);
          if (r.verdict !== 'failed') continue;
          expect(r.brokenAt?.code, `${JSON.stringify(options)}: ${r.brokenAt?.message ?? ''}`).not.toBe('CHAIN_UNSUPPORTED_ALGORITHM');
          // The text names the same break.
          expect(formatDumpReportText(r)).toContain(`broken at: [${r.brokenAt?.code ?? ''}]`);
        }
      });
    }
  });
}
