/**
 * The walks of the Server's two paged cross-record exports, read from page
 * files: `GET /v1/audit-vault/export` (verified with verify-core's
 * `verifyBulkExport`) and `GET /v1/audit-vault/schema-chain/export`
 * (`verifySchemaChainExport`). A walk is every page from the first to the one
 * whose nextCursor is null, saved one page per file as JSON or NDJSON, given
 * as the files or as the directory that holds them.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import {
  auditVaultExportKind,
  verifyBulkExport,
  verifySchemaChainExport,
  type AgentPublicKeyJwk,
  type AnchorDocumentInput,
  type DistrustedKey,
  type ExportChainResult,
  type ExportWalkResultBase,
  type FederationKeyEntry,
  type SuppliedKeyEntry,
  type VaultCheckpointsPage,
  type VerifyBulkExportResult,
  type VerifySchemaChainExportResult,
  type WalkAnchorsReport,
} from '@agledger/verify-core';
import { checkAsOf, verdictLine } from './anchor-inputs.js';
import {
  cannotVerify,
  consequenceMark,
  exitCodeFor,
  exportResultWithFlags,
  flagWording,
  headline,
  keyTrustLines,
  unwrapKeys,
  wrapped,
  type CliResult,
  type ParsedArgs,
} from './cli.js';

/** One page file of a walk, and where it sorts. */
interface PageFile {
  path: string;
  text: string;
  kind: 'bulk' | 'schema-chain';
  /** The first entry's id (bulk) or chain position (schema chain); null on a page with no entry. */
  first: string | number | null;
  /**
   * On a page with no entry, where its `nextCursor` resumes: the entry id it
   * resumes after (bulk) or the offset it resumes at (schema chain). A
   * held-back page can be empty and hand back the cursor it was sent, so it
   * sits right after the page that issued that cursor. Null when it has none.
   */
  resume: string | number | null;
}

/** The first non-empty line of a text, parsed, or undefined. */
function firstLine(text: string): unknown {
  const line = text.split(/\r?\n/).find((l) => l.trim() !== '');
  if (line === undefined) return undefined;
  try {
    return JSON.parse(line);
  } catch {
    return undefined;
  }
}

const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);

/** A page file's kind and first entry, or null when the text is no export page. */
function readPageFile(path: string): PageFile | null {
  let text: string;
  try {
    text = readFileSync(path, 'utf-8');
  } catch {
    return null;
  }
  let whole: unknown;
  try {
    whole = JSON.parse(text);
  } catch {
    whole = undefined;
  }
  const pages: unknown[] = Array.isArray(whole) ? whole : whole !== undefined ? [whole] : [];
  if (whole !== undefined && !(isObject(whole) && whole['kind'] === 'metadata')) {
    const page = pages[0];
    const kind = auditVaultExportKind(page);
    if (kind === null || !isObject(page)) return null;
    const row = (page['data'] as unknown[])[0];
    return { path, text, kind, first: firstOf(kind, row), resume: resumeOf(kind, page['nextCursor']) };
  }
  // NDJSON: a metadata line, then the entry lines.
  const meta = whole ?? firstLine(text);
  if (!isObject(meta) || meta['kind'] !== 'metadata' || !isObject(meta['chainMetadata'])) return null;
  const kind = auditVaultExportKind({ data: [], chainMetadata: meta['chainMetadata'] });
  if (kind === null) return null;
  const entryLine = text.split(/\r?\n/).find((l) => l.includes('"kind":"entry"'));
  let row: unknown;
  try {
    row = entryLine === undefined ? undefined : JSON.parse(entryLine);
  } catch {
    row = undefined;
  }
  return { path, text, kind, first: firstOf(kind, row), resume: resumeOf(kind, meta['nextCursor']) };
}

/** Where a page's `nextCursor` resumes: the entry id after which (bulk) or the offset at which (schema chain); null when it does not decode. */
function resumeOf(kind: PageFile['kind'], cursor: unknown): string | number | null {
  if (typeof cursor !== 'string' || cursor === '') return null;
  let value: unknown;
  try {
    value = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  if (!isObject(value)) return null;
  if (kind === 'bulk') return typeof value['after_id'] === 'string' ? value['after_id'].toLowerCase() : null;
  return typeof value['offset'] === 'number' ? value['offset'] : null;
}

function firstOf(kind: PageFile['kind'], row: unknown): string | number | null {
  if (!isObject(row)) return null;
  if (kind === 'bulk') return typeof row['id'] === 'string' ? row['id'].toLowerCase() : null;
  return typeof row['chainPosition'] === 'number' ? row['chainPosition'] : null;
}

function isDirectory(path: string): boolean {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

/** The page files of a directory: every .json and .ndjson file directly in it. */
function pageFilesIn(dir: string): string[] {
  return readdirSync(dir)
    .filter((f) => /\.(json|ndjson)$/i.test(f))
    .map((f) => join(dir, f))
    .filter((p) => !isDirectory(p));
}

/**
 * The page files a run names, when it names a walk: more than one file, a
 * file that holds an export page, or a directory of page files with no
 * audit_vault.ndjson. Null when the targets are a dump or an /audit-export
 * file, and a message when they name a walk that cannot be read as one.
 */
export function exportWalkFiles(targets: readonly string[]): PageFile[] | string | null {
  const [target] = targets;
  if (targets.length === 1 && target !== undefined) {
    if (isDirectory(target)) {
      if (existsSync(join(target, 'audit_vault.ndjson'))) return null;
      const read = pageFilesIn(target).map(readPageFile);
      const pages = read.filter((p): p is PageFile => p !== null);
      if (pages.length === 0) return null;
      if (pages.length < read.length) {
        return `${target} holds export page files and ${read.length - pages.length} .json or .ndjson file(s) that are not pages of GET /v1/audit-vault/export or GET /v1/audit-vault/schema-chain/export. Give a directory that holds one walk's pages and nothing else.`;
      }
      return ordered(pages);
    }
    const page = readPageFile(target);
    return page === null ? null : [page];
  }
  const pages: PageFile[] = [];
  for (const target of targets) {
    if (isDirectory(target)) return `${target} is a directory. Give the page files of one walk, or the one directory that holds them.`;
    if (!existsSync(target)) return `Cannot read ${target}: no such file or directory.`;
    const page = readPageFile(target);
    if (page === null) return `${target} is not a page of GET /v1/audit-vault/export or GET /v1/audit-vault/schema-chain/export. Several targets are read as the pages of one walk.`;
    pages.push(page);
  }
  return ordered(pages);
}

/**
 * The pages in walk order, taken from what they hold, not from their names:
 * the bulk export is served in entry-id order and the schema chain in
 * position order. A page with no entry sits where its `nextCursor` resumes,
 * after the page that issued that cursor (a held-back page, empty, hands
 * back the cursor it was sent). A page with no entry and no cursor sorts
 * last.
 */
function ordered(pages: PageFile[]): PageFile[] | string {
  const kinds = new Set(pages.map((p) => p.kind));
  if (kinds.size > 1) {
    return 'The files hold pages of both GET /v1/audit-vault/export and GET /v1/audit-vault/schema-chain/export. Verify each walk on its own.';
  }
  const key = (p: PageFile): { at: string | number; rank: number } | null =>
    p.first !== null ? { at: p.first, rank: 0 } : p.resume !== null ? { at: p.resume, rank: 1 } : null;
  return [...pages].sort((a, b) => {
    const ka = key(a);
    const kb = key(b);
    if (ka === null || kb === null) return ka === kb ? a.path.localeCompare(b.path) : ka === null ? 1 : -1;
    if (ka.at !== kb.at) return ka.at < kb.at ? -1 : 1;
    if (ka.rank !== kb.rank) return ka.rank - kb.rank;
    return a.path.localeCompare(b.path);
  });
}

/** What runCli has already read and checked from the flags. */
export interface WalkInputs {
  trustAnchors: string[];
  distrustedKeys: DistrustedKey[];
  agentKeys: AgentPublicKeyJwk[] | undefined;
  federationKeys: FederationKeyEntry[] | undefined;
  /** `--anchor-doc` documents, read. */
  anchorDocuments: AnchorDocumentInput[] | undefined;
}

/** Read each `--checkpoints` file (a GET /v1/audit-vault/checkpoints page, or an array of pages), or the usage-error message. */
function loadCheckpointPages(paths: readonly string[]): VaultCheckpointsPage[] | string {
  const out: VaultCheckpointsPage[] = [];
  for (const path of paths) {
    let doc: unknown;
    try {
      doc = JSON.parse(readFileSync(path, 'utf-8'));
    } catch (err) {
      return `Cannot read --checkpoints ${path}: ${(err as Error).message}`;
    }
    const pages = Array.isArray(doc) ? doc : [doc];
    for (const page of pages) {
      if (!isObject(page) || !Array.isArray(page['data'])) {
        return `--checkpoints ${path} is not a page of GET /v1/audit-vault/checkpoints ({ data: [...] }) or an array of them.`;
      }
      out.push(page as unknown as VaultCheckpointsPage);
    }
  }
  return out;
}

type WalkResult = VerifyBulkExportResult | VerifySchemaChainExportResult;

/** verify-core's prose for a library caller, worded for this CLI's flags. */
function walkWording(text: string): string {
  // The option is --as-of here; a page's own exportMetadata.exportDate keeps its name.
  return flagWording(text).replaceAll(/\bas exportDate\b/g, 'with --as-of').replaceAll(/(?<![.\w])exportDate\b/g, '--as-of');
}

/** A walk result with every prose string in it worded for the flags. */
function walkWithFlags<R extends WalkResult>(r: R): R {
  return {
    ...r,
    walk: { ...r.walk, incomplete: r.walk.incomplete.map(walkWording), notes: r.walk.notes.map(walkWording) },
    findings: r.findings.map((f) => ({ ...f, detail: walkWording(f.detail) })),
    ...(r.brokenAt !== undefined ? { brokenAt: { ...r.brokenAt, ...(r.brokenAt.detail !== undefined ? { detail: walkWording(r.brokenAt.detail) } : {}) } } : {}),
    chains: r.chains.map((c) => ({
      ...c,
      ...(c.sliceReason !== undefined ? { sliceReason: walkWording(c.sliceReason) } : {}),
      heldTo: { ...c.heldTo, detail: walkWording(c.heldTo.detail), checkpoints: c.heldTo.checkpoints.map((o) => ({ ...o, detail: walkWording(o.detail) })) },
      result: exportResultWithFlags(c.result),
    })),
    readTime: { ...r.readTime, ...(r.readTime.detail !== null ? { detail: walkWording(r.readTime.detail) } : {}) },
    anchors: {
      ...r.anchors,
      acknowledgements: { ...r.anchors.acknowledgements, detail: walkWording(r.anchors.acknowledgements.detail) },
      verdicts: r.anchors.verdicts.map((v) => ({ ...v, detail: walkWording(v.detail) })),
    },
    ...('query' in r ? { query: { ...r.query, detail: walkWording(r.query.detail) } } : {}),
  };
}

/** Verify a walk of page files, the CLI's report and exit code. */
export function verifyWalkCli(pages: PageFile[], parsed: ParsedArgs, inputs: WalkInputs): CliResult {
  const kind = pages[0]?.kind ?? 'bulk';
  const what = kind === 'bulk' ? 'the bulk export (GET /v1/audit-vault/export)' : 'the schema-chain export (GET /v1/audit-vault/schema-chain/export)';
  if (parsed.complianceRecords.length > 0) {
    return cannotVerify('--compliance-record applies to /audit-export files only; give the record\'s GET /v1/records/{id}/audit-export document.', parsed.reportFormat);
  }
  if (kind === 'bulk' && parsed.expectedEntryCount !== null) {
    return cannotVerify('--expected-entry-count holds one chain\'s length, and a walk of the bulk export holds many. It applies to a schema-chain walk and to /audit-export files: hold a record\'s chain to a count with its GET /v1/records/{id}/audit-export document.', parsed.reportFormat);
  }
  const asOfError = parsed.asOf === null ? null : checkAsOf(parsed.asOf);
  if (asOfError !== null) return cannotVerify(asOfError, parsed.reportFormat);
  const checkpoints = parsed.checkpoints.length > 0 ? loadCheckpointPages(parsed.checkpoints) : undefined;
  if (typeof checkpoints === 'string') return cannotVerify(checkpoints, parsed.reportFormat);

  let publicKeys: Record<string, string> | ReadonlyArray<SuppliedKeyEntry> | undefined;
  if (parsed.keys !== null) {
    try {
      publicKeys = unwrapKeys(JSON.parse(readFileSync(parsed.keys, 'utf-8')));
    } catch (err) {
      return cannotVerify(`Cannot read --keys file ${parsed.keys}: ${(err as Error).message}`, parsed.reportFormat);
    }
  }
  const options = {
    ...(publicKeys !== undefined ? { publicKeys } : {}),
    ...(parsed.requireKeyId !== null ? { requireKeyId: parsed.requireKeyId } : {}),
    requireSuppliedKeys: parsed.requireSuppliedKeys,
    ...(inputs.agentKeys !== undefined ? { agentKeys: inputs.agentKeys } : {}),
    ...(inputs.federationKeys !== undefined ? { federationKeys: inputs.federationKeys } : {}),
    allowAfterRetirement: parsed.allowAfterRetirement,
    trustAnchors: inputs.trustAnchors,
    distrustedKeys: inputs.distrustedKeys,
    ...(parsed.asOf !== null ? { exportDate: parsed.asOf } : {}),
    ...(inputs.anchorDocuments !== undefined ? { anchorDocuments: inputs.anchorDocuments } : {}),
    ...(checkpoints !== undefined ? { checkpoints } : {}),
  };
  const texts = pages.map((p) => p.text);
  let result: WalkResult;
  try {
    result = kind === 'bulk'
      ? verifyBulkExport(texts, options)
      : verifySchemaChainExport(texts, { ...options, ...(parsed.expectedEntryCount !== null ? { expectedEntryCount: parsed.expectedEntryCount } : {}) });
  } catch (err) {
    if (err instanceof TypeError) {
      const keysFileRefused = publicKeys !== undefined && /: publicKeys/.test(err.message);
      return cannotVerify(
        keysFileRefused
          ? `${err.message}\nThe --keys file must be a {keyId: SPKI-DER-base64} map or a list of {keyId, publicKey, ...} entries (the .data list from /v1/verification-keys).`
          : walkWording(err.message),
        parsed.reportFormat,
      );
    }
    throw err;
  }
  const files = pages.map((p) => p.path);
  result = walkWithFlags(result);
  const { verdict, ...rest } = result;
  if (verdict === null) {
    return cannotVerify(
      `NO VERDICT: the walk of ${what} in ${files.length === 1 ? files[0] : `${files.length} page files`} holds no entries, so nothing was verified.`,
      parsed.reportFormat,
    );
  }
  const stdout = parsed.reportFormat === 'json'
    ? JSON.stringify({ verdict, ...rest, files }, null, 2) + '\n'
    : formatWalkReportText(result, files) + '\n';
  return { exitCode: exitCodeFor(verdict, inputs.trustAnchors.length > 0), stdout, stderr: '' };
}

/** At most this many chains are listed by name in the text report; JSON lists every one. */
const LISTED = 20;

/** The text report of a walk. */
export function formatWalkReportText(result: WalkResult, files: readonly string[]): string {
  const { verdict, keyTrust } = result;
  if (verdict === null || keyTrust === null) return `NO VERDICT: the walk holds no entries, so nothing was verified.`;
  const label = result.kind === 'bulk' ? 'bulk export walk' : 'schema-chain export walk';
  const rep = representative(result);
  const unsealed = rep?.result.historySeal.unsealedKeys.length ?? 0;
  const lines: string[] = [...(walkHeadline(result, label) ?? headline(verdict, label, keyTrust, result.valid, result.uncomputable, unsealed))];
  const mark = consequenceMark(verdict, keyTrust, result.valid, result.uncomputable);
  if (result.brokenAt !== undefined) {
    const b = result.brokenAt;
    lines.push(`  broken at: [${b.code}] ${b.chainKey === null ? 'the pages' : `${b.chainKey} pos ${b.position}`}: ${b.detail ?? ''}${mark !== null && b.code !== 'CHAIN_UNSUPPORTED_ALGORITHM' ? ` (${mark})` : ''}`);
  }
  lines.push('');
  lines.push(`  pages             : ${result.walk.pages} in ${files.length} file${files.length === 1 ? '' : 's'}, ordered by their first entry`);
  lines.push(`  walk              : ${result.walk.complete ? 'complete, from its first page to the one whose nextCursor is null' : 'NOT established as complete'}`);
  for (const reason of result.walk.incomplete) lines.push(...wrapped(`- ${reason}`, '    '));
  for (const note of result.walk.notes) lines.push(...wrapped(`note: ${note}`, '    '));
  lines.push(`  entries           : ${result.verifiedEntries}/${result.totalEntries} verified`);
  if (result.kind === 'schema-chain') {
    lines.push(`  schema chain      : ${result.orgId === null ? 'the Server-wide registrations' : `org ${result.orgId}`} (${result.orgIdSource === 'signed' ? 'the org id the entries sign' : 'as the pages state it; no entry signs one'}), checkpoint key ${result.checkpointKey}`);
  }
  lines.push(`  chains            : ${chainsSummary(result.chains)}`);
  lines.push(`  chain ends        : ${endsSummary(result.chains)}`);
  if (result.kind === 'bulk') {
    const [first = '', ...rest] = wrapped(`${result.query.established ? `${querySummary(result.query.filter)}, established by ${result.query.source === 'query_hash' ? 'the pages\' queryHash' : 'the walk\'s cursors'}` : `NOT established. ${result.query.detail}`}`, '', 76);
    lines.push(`  query             : ${first}`, ...rest.map((l) => `    ${l}`));
  }
  lines.push(`  read time         : ${readTimeSummary(result)}`);
  if (result.readTime.detail !== null) lines.push(...wrapped(result.readTime.detail, '    '));
  lines.push('  key anchoring');
  lines.push(...keyTrustLines(keyTrust, '    ', mark));
  lines.push(...walkAnchorLines(result.anchors));
  lines.push(`  page findings     : ${result.findings.length}`);
  for (const f of result.findings) lines.push(...wrapped(`[${f.code}] ${f.page === 0 ? '' : `page ${f.page}: `}${f.detail}`, '    '));
  // Every chain reads not anchored without a pin, as the headline says; the
  // list names the chains that read worse than the walk's keys explain.
  const listed = result.chains.filter((c) => c.result.verdict === 'failed' || c.result.verdict === 'unverifiable' || c.extent === 'slice'
    || (c.result.verdict === 'unanchored' && keyTrust.status !== 'no_anchor'));
  if (listed.length > 0) {
    lines.push(`  chains listed     : ${listed.length} (failed, could not verify, held in part, or not anchored under the pin)`);
    for (const c of listed.slice(0, LISTED)) {
      const b = c.result.brokenAt;
      const why = b !== undefined ? `[${b.code}] pos ${b.position}: ${b.detail ?? ''}` : c.sliceReason ?? c.result.keyTrust.detail;
      lines.push(...wrapped(`${c.chainKey} pos ${c.firstPosition}-${c.lastPosition} ${c.extent} ${verdictWord(c.result.verdict)}: ${why}`, '    '));
    }
    if (listed.length > LISTED) lines.push(`    ... and ${listed.length - LISTED} more not shown (--report-format json lists every chain)`);
  }
  lines.push(`  server statement  : ${serverStatement(result)} (unsigned; read beside the verdict, not as part of it)`);
  const projections = result.unsignedProjectionFields.filter((f) => f !== 'evidence');
  if (projections.length > 0) {
    lines.push(`  note              : ${projections.length} unsigned display projection field(s) (${projections.join(', ')}) are NOT signature-covered; attribution is the signed actorId/actorOwnerId of each entry.`);
  }
  return lines.join('\n');
}

/**
 * The headline of a walk that passed under a pin the walk's keys answer to,
 * and reads not anchored only because of what it holds of some chains: a
 * chain held in part, or one with no signature of its own verified yet (its
 * only entries waiting for their batch head). Null for every other result,
 * which reads as an export's would.
 */
function walkHeadline(result: WalkResult, label: string): string[] | null {
  if (result.verdict !== 'unanchored' || !result.valid || result.keyTrust?.status !== 'walked') return null;
  const below = result.chains.filter((c) => c.result.verdict !== 'trusted');
  const part = below.filter((c) => c.extent === 'slice').length;
  const unsigned = below.filter((c) => c.extent === 'whole' && c.result.keyTrust.status === 'no_anchored_signature').length;
  if (part + unsigned !== below.length) return null;
  const why = [
    part > 0 ? `${part} held only in part` : null,
    unsigned > 0 ? `${unsigned} with no signature of ${unsigned === 1 ? 'its' : 'their'} own verified (each entry waiting for its batch head, or written before the install began signing)` : null,
  ].filter((x) => x !== null).join(', and ');
  return [
    `[VERIFIED, NOT ANCHORED] AGLedger offline verification (${label})`,
    ...wrapped(`Nothing failed, and every signature checked here verified under a key the --trust-anchor reaches, but this is NOT a trusted verdict: ${below.length} of the walk's ${result.chains.length} chains ${below.length === 1 ? 'reads' : 'read'} as not anchored, ${why}. Each is listed below with why.`, '  '),
  ];
}

/** The chain whose verdict the walk's is. */
function representative(result: ExportWalkResultBase): ExportChainResult | undefined {
  return result.chains.find((c) => c.result.verdict === result.verdict) ?? result.chains[0];
}

function verdictWord(v: string): string {
  return v === 'unanchored' ? 'NOT ANCHORED' : v === 'unverifiable' ? 'COULD NOT VERIFY' : v === 'failed' ? 'FAILED' : 'trusted';
}

function chainsSummary(chains: readonly ExportChainResult[]): string {
  const by = new Map<string, number>();
  for (const c of chains) by.set(c.result.verdict, (by.get(c.result.verdict) ?? 0) + 1);
  const slices = chains.filter((c) => c.extent === 'slice').length;
  const verdicts = ['trusted', 'unanchored', 'unverifiable', 'failed'].filter((v) => by.has(v)).map((v) => `${by.get(v)} ${v}`).join(', ');
  return `${chains.length} (${chains.length - slices} whole, ${slices} held in part): ${verdicts}`;
}

function endsSummary(chains: readonly ExportChainResult[]): string {
  const signed = chains.filter((c) => c.heldTo.by === 'signed_checkpoint').length;
  const listed = chains.reduce((sum, c) => sum + c.heldTo.checkpoints.length, 0);
  return `each verified through the last position the walk holds; ${signed} of ${chains.length} held there by a signed checkpoint, ${chains.length - signed} by the page content${listed > 0 ? ` (${listed} listed checkpoint${listed === 1 ? '' : 's'} compared)` : ' (--checkpoints holds a chain\'s end to a signed checkpoint)'}`;
}

function querySummary(filter: VerifyBulkExportResult['query']['filter']): string {
  if (filter === null) return 'unknown';
  const parts = [
    filter.from !== null ? `from ${filter.from}` : null,
    filter.to !== null ? `to ${filter.to}` : 'no to bound',
    filter.recordId !== null ? `recordId ${filter.recordId}` : null,
    filter.agentId !== null ? `agentId ${filter.agentId}` : null,
  ].filter((x) => x !== null);
  return parts.join(', ');
}

/** The anchor lines of a walk's text report. */
function walkAnchorLines(anchors: WalkAnchorsReport): string[] {
  if (anchors.applicability === 'skipped_no_input') return ['  anchors           : none given (--anchor-doc reads documents from the anchor bucket)'];
  const c = anchors.counts;
  const compared = c.agree + c.disagree + c.accounted;
  const lines = [
    ...wrapped(`anchors           : ${anchors.verdicts.length} document(s): agree ${c.agree}, disagree ${c.disagree}, accounted ${c.accounted}, not comparable ${c.notComparable}${compared === 0 ? '; none was compared with a chain, so this run holds nothing to the bucket' : ''}`, '  '),
    ...wrapped(anchors.judgedThroughIat === null
      ? 'judged through: no page states its read time and none was given; an anchor at or below a chain\'s last entry held is judged, one above it is listed (give --as-of, the time the last page was read, to judge it)'
      : `judged through: iat ${anchors.judgedThroughIat} (${new Date(anchors.judgedThroughIat * 1000).toISOString()}), from ${judgedThroughFrom(anchors.judgedThroughSource)}`, '    '),
    ...wrapped(`lost history: ${anchors.acknowledgements.detail}`, '    '),
  ];
  for (const v of anchors.verdicts) lines.push(...wrapped(verdictLine(v, '', v.chainKey), '    '));
  return lines;
}

function judgedThroughFrom(source: WalkAnchorsReport['judgedThroughSource']): string {
  return source === 'pages' ? 'the latest page\'s own read time (exportMetadata.exportDate), less one second'
    : source === 'exportDate' ? '--as-of, less one second'
      : 'the checkpoint block';
}

function readTimeSummary(result: WalkResult): string {
  const t = result.readTime;
  if (t.exportDate === null) return 'none: no page states its read time (exportMetadata.exportDate) and --as-of was not given';
  const from = t.source === 'pages' ? 'each page read at its own exportMetadata.exportDate'
    : t.source === 'option' ? 'given with --as-of, for pages that state no read time'
      : t.source === 'checkpoint_evidence' ? 'the latest checkpointEvidence.evidenceReadAt the pages state, for pages that state no read time'
        : 'pages that state their read time read at it, and the rest dated by --as-of or the checkpoint block';
  return `${t.exportDate} (latest), ${from}`;
}

function serverStatement(result: WalkResult): string {
  if (result.kind === 'bulk') {
    const s = result.serverStatement.hashChainValid;
    const bad = s.filter((v) => v === false).length;
    return `hashChainValid ${bad === 0 ? 'true' : 'false'} on ${bad === 0 ? `all ${s.length}` : `${bad} of ${s.length}`} page${s.length === 1 ? '' : 's'}`;
  }
  const s = result.serverStatement;
  return `chainIntegrity ${String(s.chainIntegrity)}${s.chainIntegrityReason !== null ? ` (${s.chainIntegrityReason}${s.brokenAtPosition !== null ? ` at ${s.brokenAtPosition}` : ''})` : ''}, total ${String(s.total)}`;
}
