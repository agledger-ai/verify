/**
 * Walks of the Server's two paged cross-record exports, read from page files.
 *
 * `fixtures/live-4.0.0/` holds unmodified pages a Server 4.0.0 install served
 * under an ML-DSA-87 vault key on the batched signing cadence, each walked
 * from the first page to the one whose nextCursor is null:
 *
 * - `bulk-ndjson`: GET /v1/audit-vault/export?format=ndjson, two pages;
 * - `schema-json`: GET /v1/audit-vault/schema-chain/export, three pages;
 * - `schema-serverwide`: the Server-wide schema chain, which holds no entry;
 * - `verification-keys.json`: that install's /v1/verification-keys.
 *
 * These pages were served before the Server stated a page's read time, so
 * they carry no `exportMetadata.exportDate`: they exercise the path for pages
 * that state none, dated by `--as-of`. The conformance corpus
 * (`testdata/conformance/bulk`, `schema-chain`) holds walks that carry it.
 *
 * Tests edit copies in a temporary directory, never the files.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { buildBin } from './built-bin.js';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  EXIT_CANNOT_VERIFY,
  EXIT_NOT_ANCHORED,
  EXIT_OK,
  EXIT_VERIFICATION_FAILED,
  runCli,
} from '../src/cli.js';

const LIVE = join(import.meta.dirname, 'fixtures', 'live-4.0.0');
const KEYS = join(LIVE, 'verification-keys.json');
const PIN = (() => {
  const key = (JSON.parse(readFileSync(KEYS, 'utf8')) as { data: Array<{ publicKey: string }> }).data[0]!;
  return `sha256:${createHash('sha256').update(Buffer.from(key.publicKey, 'base64')).digest('hex')}`;
})();

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'agledger-verify-walk-'));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

/** A copy of a fixture walk in the temporary directory. */
function copyOf(walk: string): string {
  const to = join(dir, walk);
  cpSync(join(LIVE, walk), to, { recursive: true });
  return to;
}
const filesIn = (d: string): string[] => readdirSync(d).sort().map((f) => join(d, f));

/** Edit each NDJSON line of a page file. */
function editLines(file: string, edit: (line: Record<string, unknown>) => void): void {
  const lines = readFileSync(file, 'utf8').split('\n').map((l) => {
    const v = JSON.parse(l) as Record<string, unknown>;
    edit(v);
    return JSON.stringify(v);
  });
  writeFileSync(file, lines.join('\n'));
}

const NEWEST = new Set(['01a24216-dc97-7147-8303-787463806990', '01a24216-dd6d-7b6d-92ab-f8407afe2e86', '01a24216-ddd1-761a-91c4-af9cd2723bde']);

describe('a bulk export walk', () => {
  it('verifies trusted under the pin from its page files, in any order given', () => {
    const files = filesIn(copyOf('bulk-ndjson')).reverse();
    const r = runCli([...files, '--trust-anchor', PIN]);
    expect(r.stderr).toBe('');
    expect(r.exitCode).toBe(EXIT_OK);
    expect(r.stdout).toMatch(/^\[PASS\] AGLedger offline verification \(bulk export walk\)/);
    expect(r.stdout).toContain('  pages             : 2 in 2 files, put in walk order by what they hold');
    expect(r.stdout).toContain('  walk              : ends at a null nextCursor, and nothing in the pages shows one missing.');
    expect(r.stdout).not.toMatch(/complete|where it began/);
    expect(r.stdout).toContain('  entries           : 69/69 verified');
    expect(r.stdout).toContain('  chains            : 26 (26 whole, 0 held in part): 26 trusted');
  });

  it('verifies the directory that holds the pages, and reports JSON with the files in walk order', () => {
    const d = copyOf('bulk-ndjson');
    const r = runCli([d, '--trust-anchor', PIN, '--report-format', 'json']);
    expect(r.exitCode).toBe(EXIT_OK);
    const report = JSON.parse(r.stdout) as { verdict: string; kind: string; files: string[]; walk: { endsAtNullCursor: boolean }; chains: unknown[] };
    expect(report).toMatchObject({ verdict: 'trusted', kind: 'bulk', walk: { endsAtNullCursor: true, incomplete: [] }, capped: [] });
    expect(report.files).toEqual(filesIn(d));
    expect(report.chains).toHaveLength(26);
  });

  it('reads VERIFIED, NOT ANCHORED and exits 0 with no pin', () => {
    const r = runCli([copyOf('bulk-ndjson')]);
    expect(r.exitCode).toBe(EXIT_OK);
    expect(r.stdout).toMatch(/^\[VERIFIED, NOT ANCHORED\]/);
    expect(r.stdout).not.toContain('chains listed');
  });

  it('exits 3 on a walk that stops early, naming why and each chain held in part', () => {
    const [first] = filesIn(copyOf('bulk-ndjson'));
    const r = runCli([first!, '--trust-anchor', PIN]);
    expect(r.exitCode).toBe(EXIT_NOT_ANCHORED);
    expect(r.stdout).toContain('  walk              : does NOT end at a null nextCursor, or shows a page missing (each reason\n    below), so it reads VERIFIED, NOT ANCHORED at best');
    expect(r.stdout).toContain('  not anchored because: ');
    expect(r.stdout).toContain('- [walk_not_read_to_end] ');
    expect(r.stdout).toContain('The last page has a nextCursor: more entries follow it.');
    expect(r.stdout).toMatch(/chains listed {5}: \d+ \(failed, could not verify, held in part/);
    expect(r.stdout.replaceAll(/\s+/g, ' ')).toContain('but this is NOT a trusted verdict: the walk does not end at a null nextCursor, or shows a page missing. Each is listed under "not anchored because" below.');
  });

  it('exits 1 on an edited entry, naming its chain and position', () => {
    const [first] = filesIn(copyOf('bulk-ndjson'));
    editLines(first!, (l) => {
      if (l['recordId'] === '01a23f96-8044-7374-9ac5-7fa03a4ba4f1' && l['chainPosition'] === 3) l['payloadHash'] = '00'.repeat(32);
    });
    const r = runCli([dirname(first!), '--trust-anchor', PIN]);
    expect(r.exitCode).toBe(EXIT_VERIFICATION_FAILED);
    expect(r.stdout).toMatch(/^\[FAIL\]/);
    expect(r.stdout).toContain('  broken at: [CHAIN_HASH_MISMATCH] 01a23f96-8044-7374-9ac5-7fa03a4ba4f1 pos 3:');
  });

  it('exits 1 on a key that differs between pages', () => {
    const files = filesIn(copyOf('bulk-ndjson'));
    editLines(files[1]!, (l) => {
      if (l['kind'] === 'metadata') {
        const keys = l['signingPublicKeys'] as Record<string, string>;
        const kid = Object.keys(keys)[0]!;
        keys[kid] = keys[kid]!.replace(/.{8}$/, 'AAAAAAAA');
      }
    });
    const r = runCli([...files, '--trust-anchor', PIN]);
    expect(r.exitCode).toBe(EXIT_VERIFICATION_FAILED);
    expect(r.stdout).toContain('  broken at: [EXPORT_PAGE_CONFLICT] the pages:');
  });

  it('dates proofless batched entries with --as-of, and without it fails them naming the flag', () => {
    const files = filesIn(copyOf('bulk-ndjson'));
    for (const f of files) editLines(f, (l) => { if (NEWEST.has(l['recordId'] as string)) delete l['batch']; });
    const undated = runCli([...files, '--trust-anchor', PIN]);
    expect(undated.exitCode).toBe(EXIT_VERIFICATION_FAILED);
    expect(undated.stdout.replaceAll(/\s+/g, ' ')).toContain('Give the time the last page was read with --as-of: an entry written within 300 seconds');
    const dated = runCli([...files, '--trust-anchor', PIN, '--as-of', '2026-12-04T17:26:00Z', '-f', 'json']);
    const report = JSON.parse(dated.stdout) as { verdict: string; valid: boolean; readTime: { exportDate: string; source: string } };
    expect(report).toMatchObject({ verdict: 'unanchored', valid: true, readTime: { exportDate: '2026-12-04T17:26:00Z', source: 'option' } });
    expect(dated.exitCode).toBe(EXIT_NOT_ANCHORED);
    const text = runCli([...files, '--trust-anchor', PIN, '--as-of', '2026-12-04T17:26:00Z']);
    expect(text.stdout.replaceAll(/\s+/g, ' ')).toContain('3 of the walk\'s 26 chains read as not anchored, 3 with no signature of their own verified (each entry waiting for its batch head, or written before the install began signing).');
  });

  it('refuses flags that do not apply to it, before reading a verdict', () => {
    const d = copyOf('bulk-ndjson');
    const notPage = join(dir, 'not-a-page.json');
    writeFileSync(notPage, '{"checkpointing":{}}');
    const rewind = join(dir, 'rewind.json');
    writeFileSync(rewind, '{"blocked":false,"openFindings":[]}');
    for (const [args, message] of [
      [['--expected-entry-count', '69'], /^--expected-entry-count holds one chain's length, and a walk of the bulk export holds many/],
      [['--as-of', 'yesterday'], /^--as-of must be an RFC 3339 instant/],
      [['--compliance-record', KEYS], /^--compliance-record applies to \/audit-export files only/],
      [['--checkpoints', notPage], /^--checkpoints .* is not a page of GET \/v1\/audit-vault\/checkpoints/],
      [['--checkpoints', '/nonexistent/checkpoints.json'], /^Cannot read --checkpoints/],
      [['--acknowledgements', rewind], /^--acknowledgements \S+rewind\.json is a GET \/v1\/admin\/vault\/rewind response, which reports the rewind state and carries no signed RESTORE_EPOCH entry/],
    ] as const) {
      const r = runCli([d, ...args]);
      expect(r.exitCode).toBe(EXIT_CANNOT_VERIFY);
      expect(r.stderr).toMatch(message);
    }
  });
});

describe('a schema-chain export walk', () => {
  it('verifies trusted under the pin, with the org its entries sign', () => {
    const r = runCli([copyOf('schema-json'), '--trust-anchor', PIN]);
    expect(r.exitCode).toBe(EXIT_OK);
    expect(r.stdout).toMatch(/^\[PASS\] AGLedger offline verification \(schema-chain export walk\)/);
    expect(r.stdout).toContain('  schema chain      : org 01a23f95-ffb9-7fd5-99db-01662f3642a7 (the org id the entries sign), checkpoint key aae1d7f9-6a48-87e2-9ef7-2a245584c602');
    expect(r.stdout).toContain('  server statement  : chainIntegrity true, total 8 (unsigned; read beside the verdict, not as part of it)');
  });

  it('lists the payload fields the Server writes unsigned, and fails a payload key nothing writes', () => {
    const d = copyOf('schema-json');
    expect(runCli([d, '--trust-anchor', PIN]).stdout.replaceAll(/\s+/g, ' ')).toMatch(/note : \d+ payload field\(s\) \(payload\.[a-zA-Z.]+(, payload\.[a-zA-Z]+)*\) are written by the Server beside the signed statement and NOT signature-covered/);
    const [first] = filesIn(d);
    const page = JSON.parse(readFileSync(first!, 'utf8')) as { data: Array<{ payload: Record<string, unknown> }> };
    page.data[0]!.payload['injected'] = 'x';
    writeFileSync(first!, JSON.stringify(page));
    const r = runCli([d, '--trust-anchor', PIN]);
    expect(r.exitCode).toBe(EXIT_VERIFICATION_FAILED);
    expect(r.stdout).toContain('[CHAIN_PAYLOAD_BINDING_MISMATCH]');
  });

  it('holds the chain to --expected-entry-count', () => {
    const d = copyOf('schema-json');
    expect(runCli([d, '--trust-anchor', PIN, '--expected-entry-count', '8']).exitCode).toBe(EXIT_OK);
    expect(runCli([d, '--trust-anchor', PIN, '--expected-entry-count', '9']).exitCode).toBe(EXIT_VERIFICATION_FAILED);
  });

  it('exits 1 when the stated org is not the one the entries sign', () => {
    const files = filesIn(copyOf('schema-json'));
    for (const f of files) {
      const page = JSON.parse(readFileSync(f, 'utf8')) as { chainMetadata: Record<string, unknown> };
      page.chainMetadata['orgId'] = '01a23f95-0000-7000-8000-000000000001';
      writeFileSync(f, JSON.stringify(page));
    }
    const r = runCli([...files, '--trust-anchor', PIN]);
    expect(r.exitCode).toBe(EXIT_VERIFICATION_FAILED);
    expect(r.stdout).toContain('[CHAIN_PAYLOAD_BINDING_MISMATCH]');
  });

  it('exits 2 on a walk with no entries, saying nothing was verified', () => {
    const d = copyOf('schema-serverwide');
    const r = runCli([d, '--trust-anchor', PIN]);
    expect(r.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(r.stdout).toBe('');
    expect(r.stderr).toBe(`NO VERDICT [EMPTY_WALK]: the walk of the schema-chain export (GET /v1/audit-vault/schema-chain/export) in ${join(d, 'page-01.json')} holds no entries, so nothing was verified.\n`);
    const j = runCli([d, '-f', 'json']);
    expect(j.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(JSON.parse(j.stdout)).toMatchObject({ ok: false, error: { kind: 'input', code: 'EMPTY_WALK' } });
  });
});

describe('what is not one walk', () => {
  it('refuses pages of both exports, a second target that is no page, and a directory among files', () => {
    const bulk = filesIn(copyOf('bulk-ndjson'));
    const schema = filesIn(copyOf('schema-json'));
    expect(runCli([bulk[0]!, schema[0]!]).stderr).toMatch(/^The files hold pages of both/);
    expect(runCli([schema[0]!, KEYS]).stderr).toBe(`Several targets are read as the pages of one walk of GET /v1/audit-vault/export or GET /v1/audit-vault/schema-chain/export, and 1 of the 2 given is not one.\n  ${KEYS}: not a page of GET /v1/audit-vault/export or GET /v1/audit-vault/schema-chain/export\n`);
    expect(runCli([schema[0]!, dir]).stderr).toContain(`  ${dir}: a directory: a dump directory, or the directory of one walk's pages, is given on its own`);
    for (const args of [[bulk[0]!, schema[0]!], [schema[0]!, KEYS]]) expect(runCli(args).exitCode).toBe(EXIT_CANNOT_VERIFY);
  });

  it('refuses a directory mixing pages with other JSON', () => {
    const d = copyOf('schema-json');
    cpSync(KEYS, join(d, 'keys.json'));
    const r = runCli([d]);
    expect(r.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(r.stderr).toMatch(/holds export page files and 1 \.json or \.ndjson file\(s\) that are not pages/);
  });
});

describe('the bin on a walk', () => {
  // The bin runs dist/cli.js. It is built here from src, beside the bin, in a
  // directory of its own inside the package so @agledger/verify-core resolves,
  // so the test runs this source whether or not dist/ is built or current.
  let built: ReturnType<typeof buildBin>;
  beforeAll(() => {
    built = buildBin();
  });
  afterAll(() => {
    built.remove();
  });
  const run = (args: string[]) => spawnSync(process.execPath, [built.bin, ...args], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });

  it('exits 0, 1, 2 and 3 as the walk reads', () => {
    const bulk = copyOf('bulk-ndjson');
    expect(run([bulk, '--trust-anchor', PIN]).status).toBe(EXIT_OK);
    expect(run([filesIn(bulk)[0]!, '--trust-anchor', PIN]).status).toBe(EXIT_NOT_ANCHORED);
    expect(run([copyOf('schema-serverwide')]).status).toBe(EXIT_CANNOT_VERIFY);
    const schema = copyOf('schema-json');
    editLines(filesIn(schema)[1]!, (page) => {
      ((page['data'] as Array<Record<string, unknown>>)[0]!)['previousHash'] = '00'.repeat(32);
    });
    const failed = run([schema, '--trust-anchor', PIN, '-f', 'json']);
    expect(failed.status).toBe(EXIT_VERIFICATION_FAILED);
    expect((JSON.parse(failed.stdout) as { verdict: string }).verdict).toBe('failed');
  });

  it('holds chain ends to a page of signed checkpoints the Server served', () => {
    const bulk = copyOf('bulk-ndjson');
    const listed = join(LIVE, 'checkpoints.json');
    const held = run([bulk, '--trust-anchor', PIN, '--checkpoints', listed]);
    expect(held.status).toBe(EXIT_OK);
    expect(held.stdout).toMatch(/query {13}: /);
    expect(held.stdout).toMatch(/chain ends {8}: .* 9 of 26 held there by a signed checkpoint/);
    const json = JSON.parse(run([bulk, '--trust-anchor', PIN, '--checkpoints', listed, '-f', 'json']).stdout) as {
      chains: Array<{ heldTo: { by: string } }>;
    };
    expect(json.chains.filter((c) => c.heldTo.by === 'signed_checkpoint')).toHaveLength(9);

    const edited = join(dir, 'checkpoints-edited.json');
    const page = JSON.parse(readFileSync(listed, 'utf8')) as { data: Array<Record<string, unknown>> };
    const row = page.data.find((r) => r['chain'] === 'record')!;
    row['payloadHash'] = 'ab'.repeat(32);
    writeFileSync(edited, JSON.stringify(page));
    const r = run([bulk, '--trust-anchor', PIN, '--checkpoints', edited, '-f', 'json']);
    expect(r.status).toBe(EXIT_VERIFICATION_FAILED);
    // A listed checkpoint is named by the --checkpoints file it came from.
    expect((JSON.parse(r.stdout) as { brokenAt: { detail: string } }).brokenAt.detail).toContain(`Listed checkpoint --checkpoints ${edited} data[`);
    // A genuine listing holds the set of chains: none it names inside the query is missing.
    expect(JSON.parse(run([bulk, '--trust-anchor', PIN, '--checkpoints', listed, '-f', 'json']).stdout)).toMatchObject({ verdict: 'trusted', chainSet: { missing: [] } });
  });
});
