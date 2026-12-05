import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { algorithmByName, runtimeCanCompute } from '@agledger/verify-core';
import { EXIT_OK, EXIT_VERIFICATION_FAILED, exitCodeFor, runCli } from '../src/cli.js';
import { corpusGateProblems, unknownFields, type KindCoverage } from './corpus-gate.js';

/**
 * The walk, anchor and attestation kinds of the conformance corpus, run
 * through the CLI's own entry point (`runCli`, JSON report), by the rules in
 * the corpus's SPEC.md. A walk is given its page files; an anchor vector its
 * record export and one `--anchor-doc` per bucket directory its documents sit
 * in (`anchor/fork` holds one object key in two bucket copies); an
 * attestation vector its export and each `--compliance-record`. The options
 * the manifest names become their flags, and nothing else is passed: no
 * `--as-of`, since each page states its own read time.
 *
 * Everything the manifest states is asserted, and a manifest field or option
 * this runner does not read fails the vector. The gate holds the corpus to
 * the kinds the runners here know, so a manifest or `kind` a later Server
 * adds fails the suite until a runner reads it.
 */

const CONFORMANCE = join(import.meta.dirname, '..', 'testdata', 'conformance');

const COVERAGE: KindCoverage = {
  export: 'run',
  dump: 'run',
  federation: 'run',
  bulk: 'run',
  'schema-chain': 'run',
  anchor: 'run',
  attestation: 'run',
};

interface Options {
  keysFile?: string;
  requireKeyId?: string;
  requireSuppliedKeys?: boolean;
  trustAnchors?: string[];
  agentKeysFile?: string;
}

interface Vector {
  file: string;
  kind: 'bulk' | 'schema-chain' | 'anchor' | 'attestation';
  expect: 'pass' | 'fail';
  failureCode?: string;
  brokenAt?: number;
  brokenChain?: string;
  expectVerdict?: string;
  requiresAlgorithms: string[];
  options?: Options;
  expectSignatureCoverage?: { signed: number; unsigned: number; skipped: number };
  pages?: string[];
  expectChains?: Array<{ chainKey: string; firstPosition: number; lastPosition: number; entries: number }>;
  expectWalkComplete?: boolean;
  export?: string;
  anchorDocuments?: Array<{ file: string; objectKey: string }>;
  complianceRecords?: string[];
  note?: string;
}

const COMMON = ['file', 'kind', 'expect', 'failureCode', 'brokenAt', 'expectVerdict', 'requiresAlgorithms', 'options', 'expectSignatureCoverage', 'note'];
const FIELDS: Record<Vector['kind'], string[]> = {
  bulk: [...COMMON, 'pages', 'expectChains', 'expectWalkComplete', 'brokenChain'],
  'schema-chain': [...COMMON, 'pages', 'expectChains', 'expectWalkComplete'],
  anchor: [...COMMON, 'export', 'anchorDocuments'],
  attestation: [...COMMON, 'export', 'complianceRecords'],
};
const OPTIONS = ['keysFile', 'requireKeyId', 'requireSuppliedKeys', 'trustAnchors', 'agentKeysFile'];

const at = (rel: string): string => join(CONFORMANCE, rel);

/** The flags a vector's `options` name, and nothing else. */
function flagsOf(o: Options | undefined): string[] {
  const out: string[] = [];
  for (const pin of o?.trustAnchors ?? []) out.push('--trust-anchor', pin);
  if (o?.keysFile !== undefined) out.push('--keys', at(o.keysFile));
  if (o?.requireKeyId !== undefined) out.push('--require-key-id', o.requireKeyId);
  if (o?.requireSuppliedKeys === true) out.push('--require-supplied-keys');
  if (o?.agentKeysFile !== undefined) out.push('--agent-keys', at(o.agentKeysFile));
  return out;
}

/** The bucket directory a document sits in: its path less the object key it was stored under. */
function bucketDirOf(d: { file: string; objectKey: string }): string {
  if (!d.file.endsWith(`/${d.objectKey}`)) throw new Error(`${d.file} is not stored under ${d.objectKey}`);
  return d.file.slice(0, d.file.length - d.objectKey.length - 1);
}

function argvOf(v: Vector): string[] {
  const flags = [...flagsOf(v.options), '--report-format', 'json'];
  switch (v.kind) {
    case 'bulk':
    case 'schema-chain':
      return [...(v.pages ?? []).map(at), ...flags];
    case 'anchor':
      return [at(v.export as string), ...[...new Set((v.anchorDocuments ?? []).map(bucketDirOf))].flatMap((d) => ['--anchor-doc', at(d)]), ...flags];
    case 'attestation':
      return [at(v.export as string), ...(v.complianceRecords ?? []).flatMap((f) => ['--compliance-record', at(f)]), ...flags];
    default:
      throw new Error(`vector ${String((v as { file?: string }).file)}: kind ${JSON.stringify((v as { kind?: string }).kind)} has no runner here`);
  }
}

interface Report {
  verdict: string;
  valid: boolean;
  brokenAt?: { code: string; position: number; chainKey?: string | null };
  walk?: { endsAtNullCursor: boolean };
  chains?: Array<{ chainKey: string; firstPosition: number; lastPosition: number; result: { totalEntries: number } }>;
  query?: { filter: { from: string | null; to: string | null } | null };
  signatureCoverage?: { signed: number; unsigned: number; skipped: number };
}

/** A windowed walk, or one that stops early: SPEC.md has such a vector assert no verdict. */
function windowed(v: Vector, r: Report): boolean {
  if (v.expectWalkComplete === false) return true;
  if (v.expectChains?.some((c) => c.firstPosition > 1) === true) return true;
  return r.query?.filter?.from != null || r.query?.filter?.to != null;
}

function run(v: Vector): void {
  const out = runCli(argvOf(v));
  const r = JSON.parse(out.stdout) as Report;
  const walk = v.kind === 'bulk' || v.kind === 'schema-chain';
  expect(r.valid, JSON.stringify(r.brokenAt ?? null)).toBe(v.expect === 'pass');
  const pinned = (v.options?.trustAnchors?.length ?? 0) > 0;
  expect(out.exitCode).toBe(v.expect === 'fail' ? EXIT_VERIFICATION_FAILED : exitCodeFor(r.verdict as never, pinned));
  if (v.expectVerdict !== undefined) expect(r.verdict).toBe(v.expectVerdict);
  else if (v.expect === 'pass' && pinned && !(walk && windowed(v, r))) {
    expect(r.verdict).toBe('trusted');
    expect(out.exitCode).toBe(EXIT_OK);
  }
  if (v.expect === 'fail') {
    expect(r.brokenAt?.code).toBe(v.failureCode);
    if (v.brokenAt !== undefined) expect(r.brokenAt?.position).toBe(v.brokenAt);
    if (v.brokenChain !== undefined) expect(r.brokenAt?.chainKey).toBe(v.brokenChain);
  }
  if (v.expectWalkComplete !== undefined) expect(r.walk?.endsAtNullCursor).toBe(v.expectWalkComplete);
  if (v.expectChains !== undefined) {
    const order = (a: { chainKey: string }, b: { chainKey: string }): number => a.chainKey.localeCompare(b.chainKey);
    const held = (r.chains ?? []).map((c) => ({ chainKey: c.chainKey, firstPosition: c.firstPosition, lastPosition: c.lastPosition, entries: c.result.totalEntries }));
    expect(held.sort(order)).toEqual([...v.expectChains].sort(order));
  }
  if (v.expectSignatureCoverage !== undefined) {
    const c = r.signatureCoverage;
    expect(c === undefined ? undefined : { signed: c.signed, unsigned: c.unsigned, skipped: c.skipped }).toEqual(v.expectSignatureCoverage);
  }
}

describe('conformance corpus: every manifest and kind is run', () => {
  it('holds no manifest or kind the runners here do not know', () => {
    expect(corpusGateProblems(CONFORMANCE, COVERAGE)).toEqual([]);
  });

  it('fails on a manifest or a kind no runner knows (a temp copy with a bogus manifest)', () => {
    const dir = mkdtempSync(join(tmpdir(), 'corpus-gate-'));
    try {
      cpSync(join(CONFORMANCE, 'manifest-anchor.json'), join(dir, 'manifest-anchor.json'));
      writeFileSync(join(dir, 'manifest-ledger-diff.json'), JSON.stringify({ vectors: [{ file: 'ledger-diff/a', kind: 'ledger-diff', expect: 'pass' }] }));
      const anchor = JSON.parse(readFileSync(join(dir, 'manifest-anchor.json'), 'utf8')) as { vectors: Array<Record<string, unknown>> };
      anchor.vectors.push({ ...anchor.vectors[0], file: 'anchor/stray', kind: 'stray' });
      writeFileSync(join(dir, 'manifest-anchor.json'), JSON.stringify(anchor));
      expect(corpusGateProblems(dir, COVERAGE)).toEqual([
        'manifest-anchor.json: vector anchor/stray has kind "stray", not "anchor".',
        'manifest-ledger-diff.json: a manifest no runner here knows. Add its kind to the corpus runners.',
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('fails a vector that carries a field no runner asserts, or a kind with no runner', () => {
    expect(unknownFields({ file: 'x', kind: 'anchor', expectHeads: 3 }, FIELDS.anchor)).toEqual(['expectHeads']);
    expect(() => run({ file: 'x', kind: 'tip-list' } as unknown as Vector)).toThrow(/has no runner here/);
  });
});

for (const kind of ['bulk', 'schema-chain', 'anchor', 'attestation'] as const) {
  const vectors = (JSON.parse(readFileSync(at(`manifest-${kind}.json`), 'utf8')) as { vectors: Vector[] }).vectors;
  describe(`conformance corpus (${kind} kind) through the CLI`, () => {
    it('carries vectors', () => {
      expect(vectors.length).toBeGreaterThan(0);
    });
    for (const v of vectors) {
      const missing = v.requiresAlgorithms.filter((name) => {
        const algorithm = algorithmByName(name);
        return algorithm === null || !runtimeCanCompute(algorithm);
      });
      it.skipIf(missing.length > 0)(`${v.file} -> ${v.expect}${v.failureCode !== undefined ? ` (${v.failureCode})` : ''}`, () => {
        expect(unknownFields(v as unknown as Record<string, unknown>, FIELDS[kind])).toEqual([]);
        expect(unknownFields(v.options ?? {}, OPTIONS)).toEqual([]);
        run(v);
      });
    }
  });
}

describe('conformance corpus: what the CLI reads from the walk and bucket vectors', () => {
  const vector = (kind: string, file: string): Vector => {
    const v = (JSON.parse(readFileSync(at(`manifest-${kind}.json`), 'utf8')) as { vectors: Vector[] }).vectors.find((x) => x.file === file);
    if (v === undefined) throw new Error(`no vector ${file}`);
    return v;
  };

  it('puts the held-back walk\'s empty retry page after the page whose cursor it hands back, in any file order', () => {
    const v = vector('bulk', 'bulk/held-back');
    const pages = [...(v.pages ?? [])].reverse().map(at);
    const r = runCli([...pages, ...flagsOf(v.options), '--report-format', 'json']);
    expect(r.exitCode).toBe(EXIT_OK);
    expect(JSON.parse(r.stdout)).toMatchObject({ verdict: 'trusted', walk: { endsAtNullCursor: true, incomplete: [] }, files: v.pages?.map(at) });
    const dir = runCli([at(v.file), ...flagsOf(v.options), '--report-format', 'json']);
    expect(JSON.parse(dir.stdout)).toMatchObject({ verdict: 'trusted', walk: { endsAtNullCursor: true } });
  });

  it('puts pages that state their cursor in walk order by it, and names a page missing between two', () => {
    const v = vector('bulk', 'bulk/valid');
    const pages = (v.pages ?? []).map(at);
    const r = runCli([...[...pages].reverse(), ...flagsOf(v.options)]);
    expect(r.exitCode).toBe(EXIT_OK);
    expect(r.stdout).toContain(`  pages             : ${pages.length} in ${pages.length} files, put in walk order by the cursor each was requested with`);
    expect(r.stdout).toContain('  walk              : ends at a null nextCursor, and the pages link by their cursors: the first');
    const json = JSON.parse(runCli([...[...pages].reverse(), ...flagsOf(v.options), '-f', 'json']).stdout) as { files: string[] };
    expect(json.files).toEqual(pages);
    // One page left out: the next page's cursor is not the nextCursor before it.
    const gap = [...pages.slice(0, 2), ...pages.slice(3)];
    const g = JSON.parse(runCli([...gap, ...flagsOf(v.options), '-f', 'json']).stdout) as { verdict: string; walk: { endsAtNullCursor: boolean; incomplete: string[] }; capped: Array<{ reason: string }> };
    expect(g.verdict).not.toBe('trusted');
    expect(g.walk.endsAtNullCursor).toBe(false);
    expect(g.walk.incomplete).toContain('Page 3 was requested with a cursor other than page 2\'s nextCursor: a page between them is missing, or the pages are not one walk.');
    expect(g.capped.map((c) => c.reason)).toContain('walk_not_read_to_end');
  });

  it('dates batched rows by their own page with no --as-of, and says so in the text report', () => {
    const v = vector('bulk', 'bulk/batched-pending-within-grace');
    const r = runCli([...(v.pages ?? []).map(at), ...flagsOf(v.options)]);
    expect(r.exitCode).toBe(EXIT_OK);
    expect(r.stdout).toMatch(/read time {9}: \S+ \(latest\), each page read at its own exportMetadata\.exportDate/);
  });

  it('reads both bucket copies of anchor/fork from one --anchor-doc per bucket directory and reports the fork', () => {
    const v = vector('anchor', 'anchor/fork');
    const r = runCli(argvOf(v));
    expect(r.exitCode).toBe(EXIT_VERIFICATION_FAILED);
    const report = JSON.parse(r.stdout) as { brokenAt: { code: string; position: number }; anchors: { verdicts: Array<{ source: string; objectKey?: string; code?: string }> } };
    expect(report.brokenAt).toMatchObject({ code: 'ANCHOR_FORK', position: v.brokenAt });
    // Both documents of the one object key, one from each bucket copy, fail as the fork.
    const docs = v.anchorDocuments ?? [];
    expect(docs).toHaveLength(2);
    expect(report.anchors.verdicts.map((x) => [x.source, x.objectKey, x.code]).sort()).toEqual(
      docs.map((d) => [at(d.file), d.objectKey, 'ANCHOR_FORK']).sort(),
    );
    // One bucket alone reads as the rewrite the fork's first document shows.
    const one = runCli([at(v.export as string), '--anchor-doc', at('anchor/fork/bucket-a'), ...flagsOf(v.options), '--report-format', 'json']);
    expect((JSON.parse(one.stdout) as { brokenAt: { code: string } }).brokenAt.code).toBe('ANCHOR_CHAIN_REWRITTEN');
  });
});
