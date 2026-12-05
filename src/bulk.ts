/**
 * The walks of the Server's two paged cross-record exports, read from page
 * files: `GET /v1/audit-vault/export` (verified with verify-core's
 * `verifyBulkExport`) and `GET /v1/audit-vault/schema-chain/export`
 * (`verifySchemaChainExport`). A walk is the pages of one query, the last
 * with a null nextCursor, saved one page per file as JSON or NDJSON, given as
 * the files or as the directory that holds them, in any order: verify-core
 * puts them in walk order by what they hold (`walk.order`).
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
import { acknowledgementRefusal, anchorVerdictLines, checkAsOf, type AcknowledgementFiles } from './anchor-inputs.js';
import {
  cannotVerify,
  capLines,
  consequenceMark,
  exitCodeFor,
  exportResultWithFlags,
  hanging,
  flagWording,
  headline,
  keyTrustLines,
  unwrapKeys,
  wrapped,
  type CliResult,
  type ParsedArgs,
} from './cli.js';

/** One page file of a walk. */
interface PageFile {
  path: string;
  text: string;
  kind: 'bulk' | 'schema-chain';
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

/** A page file's kind, or null when the text is no export page. */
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
    return { path, text, kind };
  }
  // NDJSON: a metadata line, then the entry lines.
  const meta = whole ?? firstLine(text);
  if (!isObject(meta) || meta['kind'] !== 'metadata' || !isObject(meta['chainMetadata'])) return null;
  const kind = auditVaultExportKind({ data: [], chainMetadata: meta['chainMetadata'] });
  if (kind === null) return null;
  return { path, text, kind };
}

function isDirectory(path: string): boolean {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

/** The page files of a directory: every .json and .ndjson file directly in it, by name. */
function pageFilesIn(dir: string): string[] {
  return readdirSync(dir)
    .filter((f) => /\.(json|ndjson)$/i.test(f))
    .sort()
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
      return oneKind(pages);
    }
    const page = readPageFile(target);
    return page === null ? null : [page];
  }
  const pages: PageFile[] = [];
  const missing: string[] = [];
  const refused: Array<{ path: string; what: string }> = [];
  for (const target of targets) {
    if (isDirectory(target)) {
      refused.push({ path: target, what: 'a directory: a dump directory, or the directory of one walk\'s pages, is given on its own' });
      continue;
    }
    if (!existsSync(target)) {
      missing.push(target);
      continue;
    }
    const page = readPageFile(target);
    if (page === null) refused.push({ path: target, what: targetKind(target) });
    else pages.push(page);
  }
  if (missing.length === 0 && refused.length === 0) return oneKind(pages);
  const lines = [
    pages.length > 0
      ? `Several targets are read as the pages of one walk of GET /v1/audit-vault/export or GET /v1/audit-vault/schema-chain/export, and ${missing.length + refused.length} of the ${targets.length} given ${missing.length + refused.length === 1 ? 'is not one' : 'are not'}.`
      : `Each of these targets is verified on its own: run agledger-verify once for each record export, dump directory or walk. Several targets are read only as the pages of one walk.`,
    ...refused.map((r) => `  ${r.path}: ${r.what}`),
    ...missing.map((m) => `  ${m}: no such file or directory`),
  ];
  return lines.join('\n');
}

/** What a target that is no walk page is, for the line that refuses it. */
function targetKind(path: string): string {
  let doc: unknown;
  try {
    doc = JSON.parse(readFileSync(path, 'utf-8'));
  } catch {
    return 'not JSON or NDJSON';
  }
  if (isObject(doc) && isObject(doc['exportMetadata']) && Array.isArray(doc['entries'])) return 'a record export (GET /v1/records/{id}/audit-export), verified on its own';
  return 'not a page of GET /v1/audit-vault/export or GET /v1/audit-vault/schema-chain/export';
}

function oneKind(pages: PageFile[]): PageFile[] | string {
  const kinds = new Set(pages.map((p) => p.kind));
  if (kinds.size > 1) {
    return 'The files hold pages of both GET /v1/audit-vault/export and GET /v1/audit-vault/schema-chain/export. Verify each walk on its own.';
  }
  return pages;
}

/** What runCli has already read and checked from the flags. */
export interface WalkInputs {
  trustAnchors: string[];
  distrustedKeys: DistrustedKey[];
  agentKeys: AgentPublicKeyJwk[] | undefined;
  federationKeys: FederationKeyEntry[] | undefined;
  /** `--anchor-doc` documents, read. */
  anchorDocuments: AnchorDocumentInput[] | undefined;
  /** `--acknowledgements` documents, read. */
  acknowledgements?: AcknowledgementFiles | undefined;
}

/**
 * Read each `--checkpoints` file (a GET /v1/audit-vault/checkpoints page, or
 * an array of pages), or the usage-error message. `sources` names each page
 * by the file it came from, as the report names it.
 */
function loadCheckpointPages(paths: readonly string[]): { pages: VaultCheckpointsPage[]; sources: string[] } | string {
  const out: VaultCheckpointsPage[] = [];
  const sources: string[] = [];
  for (const path of paths) {
    let doc: unknown;
    try {
      doc = JSON.parse(readFileSync(path, 'utf-8'));
    } catch (err) {
      return `Cannot read --checkpoints ${path}: ${(err as Error).message}`;
    }
    const pages = Array.isArray(doc) ? doc : [doc];
    for (const [k, page] of pages.entries()) {
      if (!isObject(page) || !Array.isArray(page['data'])) {
        return `--checkpoints ${path} is not a page of GET /v1/audit-vault/checkpoints ({ data: [...] }) or an array of them.`;
      }
      out.push(page as unknown as VaultCheckpointsPage);
      sources.push(Array.isArray(doc) ? `--checkpoints ${path}[${k}]` : `--checkpoints ${path}`);
    }
  }
  return { pages: out, sources };
}

type WalkResult = VerifyBulkExportResult | VerifySchemaChainExportResult;

/**
 * verify-core's prose for a library caller, worded for this CLI's flags, a
 * listed checkpoint named by the `--checkpoints` file it came from.
 */
function wordedForWalk(text: string, checkpointSources: readonly string[] = []): string {
  return flagWording(text).replaceAll(/\bcheckpoints\[(\d+)\]\.data\[(\d+)\]/g, (m, i: string, j: string) => {
    const source = checkpointSources[Number(i)];
    return source === undefined ? m : `${source} data[${j}]`;
  });
}

/** A walk result with every prose string in it worded for the flags. */
function walkWithFlags<R extends WalkResult>(r: R, checkpointSources: readonly string[]): R {
  const walkWording = (text: string): string => wordedForWalk(text, checkpointSources);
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
    capped: r.capped.map((c) => ({ ...c, detail: walkWording(c.detail) })),
    ...('chainSet' in r ? { chainSet: { ...r.chainSet, detail: walkWording(r.chainSet.detail) } } : {}),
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
    ...(checkpoints !== undefined ? { checkpoints: checkpoints.pages } : {}),
    ...(inputs.acknowledgements !== undefined ? { acknowledgements: inputs.acknowledgements.documents } : {}),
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
          : acknowledgementRefusal(err.message, inputs.acknowledgements?.files) ?? wordedForWalk(err.message).replace(/^verify(BulkExport|SchemaChainExport): /, ''),
        parsed.reportFormat,
      );
    }
    throw err;
  }
  // In walk order, when each file holds one page.
  const given = pages.map((p) => p.path);
  const files = result.walk.order.length === given.length ? result.walk.order.map((i) => given[i]) : given;
  result = walkWithFlags(result, checkpoints?.sources ?? []);
  const { verdict, ...rest } = result;
  if (verdict === null) {
    return cannotVerify(
      `NO VERDICT [EMPTY_WALK]: the walk of ${what} in ${files.length === 1 ? files[0] : `${files.length} page files`} holds no entries, so nothing was verified.`,
      parsed.reportFormat,
      { kind: 'input', code: 'EMPTY_WALK' },
    );
  }
  const stdout = parsed.reportFormat === 'json'
    ? JSON.stringify({ verdict, ...rest, files }, null, 2) + '\n'
    : formatWalkReportText(result, files, parsed.listAnchors) + '\n';
  return { exitCode: exitCodeFor(verdict, inputs.trustAnchors.length > 0), stdout, stderr: '' };
}

/** How verify-core's note on a walk whose pages state no cursor (a Server before 4.0.0) begins. */
const NO_CURSOR_NOTE = 'No page states the cursor it was requested with';

/** Label and text as one report field, its continuation lines indented under it. */
function field(label: string, text: string): string[] {
  const [first = '', ...rest] = wrapped(text, '', 74);
  return [`  ${label.padEnd(18)}: ${first}`, ...(rest.length > 0 ? wrapped(rest.join(' '), '    ') : [])];
}

/**
 * What the walk line says. A Server 4.0.0 page states the cursor it was
 * requested with, so the pages link one to the next; the cursors are
 * unsigned, so what else shows a removed page is named too.
 */
function walkSummary(ends: boolean, byCursor: boolean, kind: WalkResult['kind']): string {
  if (!ends) return 'does NOT end at a null nextCursor, or shows a page missing (each reason below), so it reads VERIFIED, NOT ANCHORED at best';
  const signed = kind === 'bulk'
    ? 'a chain that starts above position 1, a gap inside a chain, or a --checkpoints listing or --anchor-doc document of a chain the walk holds no entry of (chain set, below)'
    : 'the chain starting above position 1, a gap inside it, or the first page\'s count and checkpoint';
  return byCursor
    ? `ends at a null nextCursor, and the pages link by their cursors: the first was requested with none, each later one with the nextCursor of the page before it. The cursors are unsigned; a page removed with every cursor rewritten to hide it shows where something signed names what it held: ${signed}`
    : `ends at a null nextCursor, and nothing in the pages shows one missing. The pages state no cursor they were requested with (see the note), so a page missing before or between them shows only where something signed names what it held: ${signed}`;
}

/** At most this many chains are listed by name in the text report; JSON lists every one. */
const LISTED = 20;

/** The text report of a walk. */
export function formatWalkReportText(result: WalkResult, files: readonly string[], listAll = false): string {
  const { verdict, keyTrust } = result;
  if (verdict === null || keyTrust === null) return `NO VERDICT: the walk holds no entries, so nothing was verified.`;
  const label = result.kind === 'bulk' ? 'bulk export walk' : 'schema-chain export walk';
  const rep = representative(result);
  const unsealed = rep?.result.historySeal.unsealedKeys.length ?? 0;
  const lines: string[] = [...(walkHeadline(result, label) ?? headline(verdict, label, keyTrust, result.valid, result.uncomputable, unsealed, result.capped))];
  const mark = consequenceMark(verdict, keyTrust, result.valid, result.uncomputable);
  if (result.brokenAt !== undefined) {
    const b = result.brokenAt;
    lines.push(`  broken at: [${b.code}] ${b.chainKey === null ? 'the pages' : `${b.chainKey} pos ${b.position}`}: ${b.detail ?? ''}${mark !== null && b.code !== 'CHAIN_UNSUPPORTED_ALGORITHM' ? ` (${mark})` : ''}`);
  }
  lines.push('');
  // verify-core notes a walk none of whose pages states its cursor; one where only some do is incomplete.
  const byCursor = result.walk.incomplete.length === 0 && !result.walk.notes.some((n) => n.startsWith(NO_CURSOR_NOTE));
  lines.push(`  pages             : ${result.walk.pages} in ${files.length} file${files.length === 1 ? '' : 's'}, put in walk order by ${byCursor ? 'the cursor each was requested with' : 'what they hold'}`);
  lines.push(...field('walk', walkSummary(result.walk.endsAtNullCursor, byCursor, result.kind)));
  for (const reason of result.walk.incomplete) lines.push(...hanging(`- ${reason}`, '    '));
  for (const note of result.walk.notes) lines.push(...hanging(`note: ${note}`, '    '));
  lines.push(`  entries           : ${result.verifiedEntries}/${result.totalEntries} verified`);
  if (result.kind === 'schema-chain') {
    lines.push(`  schema chain      : ${result.orgId === null ? 'the Server-wide registrations' : `org ${result.orgId}`} (${result.orgIdSource === 'signed' ? 'the org id the entries sign' : 'as the pages state it; no entry signs one'}), checkpoint key ${result.checkpointKey}`);
  }
  lines.push(`  chains            : ${chainsSummary(result.chains)}`);
  if (result.kind === 'bulk') lines.push(...field('chain set', chainSetSummary(result.chainSet)));
  lines.push(`  chain ends        : ${endsSummary(result.chains)}`);
  if (result.kind === 'bulk') {
    const [first = '', ...rest] = wrapped(`${result.query.established ? `${querySummary(result.query.filter)}, established by ${result.query.source === 'query_hash' ? 'the pages\' queryHash' : 'the walk\'s cursors'}` : `NOT established. ${result.query.detail}`}`, '', 76);
    lines.push(`  query             : ${first}`, ...rest.map((l) => `    ${l}`));
  }
  lines.push(`  read time         : ${readTimeSummary(result)}`);
  if (result.readTime.detail !== null) lines.push(...wrapped(result.readTime.detail, '    '));
  lines.push('  key anchoring');
  lines.push(...keyTrustLines(keyTrust, '    ', mark));
  lines.push(...walkAnchorLines(result.anchors, listAll));
  lines.push(...capLines(verdict === 'unanchored' ? result.capped : []));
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
  const projections = result.unsignedProjectionFields.filter((f) => f !== 'evidence' && !f.startsWith('payload.'));
  if (projections.length > 0) {
    lines.push(`  note              : ${projections.length} unsigned display projection field(s) (${projections.join(', ')}) are NOT signature-covered; attribution is the signed actorId/actorOwnerId of each entry.`);
  }
  const payload = result.unsignedProjectionFields.filter((f) => f.startsWith('payload.'));
  if (payload.length > 0) {
    lines.push(...field('note', `${payload.length} payload field(s) (${payload.join(', ')}) are written by the Server beside the signed statement and NOT signature-covered: a change to one is not detected. Every other payload field is held to the signed statement.`));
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
  // What holds the whole walk is said first, by the shared headline.
  if (result.capped.length > 0) return null;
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

/** Whether the walk's set of chains was held to anything signed. */
function chainSetSummary(set: VerifyBulkExportResult['chainSet']): string {
  if (set.state === 'pages_only') return 'the chains these pages hold; no --checkpoints listing or --anchor-doc document was given to hold the set to';
  const head = set.state === 'held_to_listing' ? (set.missing.length > 0 ? 'FAILED' : 'held to the listing and anchor documents given') : 'NOT established';
  const outside = set.outside.length > 0 ? ` ${set.outside.length} chain(s) named are outside the walk's query and were not compared.` : '';
  return `${head}. ${set.detail}${outside}`;
}

/** The anchor lines of a walk's text report. */
function walkAnchorLines(anchors: WalkAnchorsReport, listAll: boolean): string[] {
  if (anchors.applicability === 'skipped_no_input') return ['  anchors           : none given (--anchor-doc reads documents from the anchor bucket)'];
  const c = anchors.counts;
  const compared = c.agree + c.disagree + c.accounted;
  const lines = [
    ...wrapped(`anchors           : ${anchors.verdicts.length} document(s): agree ${c.agree}, disagree ${c.disagree}, accounted ${c.accounted}, not comparable ${c.notComparable}${compared === 0 ? '; none was compared with a chain, so this run holds nothing to the bucket' : ''}`, '  '),
    ...wrapped(anchors.judgedThroughIat === null
      ? 'judged through: no page states its read time and none was given; an anchor at or below a chain\'s last entry held is judged, and one above it holds the walk at not anchored (give --as-of, the time the last page was read, to judge it)'
      : `judged through: iat ${anchors.judgedThroughIat} (${new Date(anchors.judgedThroughIat * 1000).toISOString()}), from ${judgedThroughFrom(anchors.judgedThroughSource)}`, '    '),
    ...wrapped(`lost history: ${anchors.acknowledgements.detail}`, '    '),
  ];
  for (const line of anchorVerdictLines(anchors.verdicts, '', listAll)) lines.push(...wrapped(line, '    '));
  return lines;
}

function judgedThroughFrom(source: WalkAnchorsReport['judgedThroughSource']): string {
  return source === 'pages' ? 'the latest page\'s own read time (exportMetadata.exportDate), less one second; it is unsigned, so an anchor above a chain\'s last entry set aside on it holds the walk at not anchored until --as-of is given'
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
