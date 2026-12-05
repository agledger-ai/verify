/**
 * The CLI's anchor-bucket, acknowledgement and compliance-record inputs
 * (`--anchor-doc`, `--as-of`, `--acknowledgements`, `--compliance-record`)
 * and the report lines for what they showed.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import {
  anchorObjectKeyOfPath,
  instantMs,
  readComplianceRecords,
  type AnchorDocumentInput,
  type AnchorVerdict,
  type ComplianceRecordInput,
  type VerifyExportResult,
} from '@agledger/verify-core';
import type { DumpAnchorsReport } from './dump-anchors.js';
import { flagWording } from './cli.js';

/** Every `.json` file under `dir`, in name order, depth first. */
function jsonFilesUnder(dir: string): string[] {
  const out: string[] = [];
  const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const e of entries) {
    const path = join(dir, e.name);
    if (e.isDirectory()) out.push(...jsonFilesUnder(path));
    else if (e.isFile() && e.name.endsWith('.json')) out.push(path);
  }
  return out;
}

/**
 * Read each `--anchor-doc` path: a file is one anchor document, a directory
 * is walked for `.json` files, and the bucket key each was stored under is
 * recovered from its path (`.../vault-anchors/<instanceId>/<chainKey>/<P>.json`,
 * or `<instanceId>/<chainKey>/<P>.json` under a copy of the `vault-anchors/`
 * prefix). Returns the usage-error message for a path that cannot be read, a
 * file that is not JSON, or a directory that holds no `.json` file: a
 * directory given and holding no document is not "none given".
 */
export function loadAnchorDocuments(paths: readonly string[]): AnchorDocumentInput[] | string {
  const out: AnchorDocumentInput[] = [];
  for (const path of paths) {
    let files: Array<{ file: string; key: string | undefined }>;
    try {
      files = statSync(path).isDirectory()
        ? jsonFilesUnder(path).map((file) => ({ file, key: anchorObjectKeyOfPath(relative(path, file)) }))
        : [{ file: path, key: anchorObjectKeyOfPath(path) }];
    } catch (err) {
      return `Cannot read --anchor-doc ${path}: ${(err as Error).message}`;
    }
    if (files.length === 0) {
      return `--anchor-doc ${path} is a directory that holds no .json file, so no anchor document was read. Give a copy of the anchor bucket's vault-anchors/ prefix (aws s3 cp --recursive s3://<bucket>/vault-anchors/ <dir>) or an anchor document file.`;
    }
    for (const { file, key } of files) {
      let document: unknown;
      try {
        document = JSON.parse(readFileSync(file, 'utf-8'));
      } catch (err) {
        return `Cannot read --anchor-doc ${file}: ${(err as Error).message}`;
      }
      out.push({ source: file, document, ...(key !== undefined ? { objectKey: key } : {}) });
    }
  }
  return out;
}

/** The `--acknowledgements` documents, read, and the file each came from. */
export interface AcknowledgementFiles {
  documents: unknown[];
  files: string[];
}

/**
 * Read each `--acknowledgements` path: a JSON file, or a directory walked for
 * `.json` files, each parsed whole (a record export, a bulk export page, or
 * an array of `acknowledgedRewinds` items). verify-core judges what each
 * holds; this only reads them. Returns the usage-error message for a path
 * that cannot be read, a file that is not JSON, or a directory with none.
 */
export function loadAcknowledgements(paths: readonly string[]): AcknowledgementFiles | string {
  const out: AcknowledgementFiles = { documents: [], files: [] };
  for (const path of paths) {
    let files: string[];
    try {
      files = statSync(path).isDirectory() ? jsonFilesUnder(path) : [path];
    } catch (err) {
      return `Cannot read --acknowledgements ${path}: ${(err as Error).message}`;
    }
    if (files.length === 0) return `--acknowledgements ${path} is a directory that holds no .json file, so no acknowledgement was read.`;
    for (const file of files) {
      try {
        out.documents.push(JSON.parse(readFileSync(file, 'utf-8')));
      } catch (err) {
        return `Cannot read --acknowledgements ${file}: ${(err as Error).message}`;
      }
      out.files.push(file);
    }
  }
  return out;
}

/**
 * verify-core's refusal of an acknowledgements source, naming the file it
 * came from: `<fn>: acknowledgements[i]...` reads `--acknowledgements <file>...`.
 * Null when the message is about something else.
 */
export function acknowledgementRefusal(message: string, files: readonly string[] | undefined): string | null {
  const m = /^\w+: acknowledgements\[(\d+)\](.*)$/s.exec(message);
  if (m === null || files === undefined) return null;
  const file = files[Number(m[1])];
  return file === undefined ? null : `--acknowledgements ${file}${m[2] ?? ''}`;
}

/** Read each `--compliance-record` file (a GET response, an array of them, or the list body), or the usage-error message. */
export function loadComplianceRecords(paths: readonly string[]): ComplianceRecordInput[] | string {
  const out: ComplianceRecordInput[] = [];
  for (const path of paths) {
    let doc: unknown;
    try {
      doc = JSON.parse(readFileSync(path, 'utf-8'));
    } catch (err) {
      return `Cannot read --compliance-record ${path}: ${(err as Error).message}`;
    }
    try {
      out.push(...readComplianceRecords(doc));
    } catch (err) {
      return `--compliance-record ${path}: ${(err as Error).message}`;
    }
  }
  return out;
}

/** The `--as-of` value, or the usage-error message. */
export function checkAsOf(value: string): string | null {
  return Number.isNaN(instantMs(value)) ? `--as-of must be an RFC 3339 instant, such as 2026-12-04T09:30:00Z (got ${value}).` : null;
}

const iso = (iat: number | null): string => (iat === null ? 'unknown' : new Date(iat * 1000).toISOString());

export function verdictLine(v: AnchorVerdict, indent: string, chainKey?: string | null): string {
  const where = `${chainKey ? `${chainKey} ` : ''}${v.position === null ? '' : `pos ${v.position} `}`;
  const tag = v.kind === 'agree' ? `agree, ${v.how === 'same_bytes' ? 'same envelope' : 'same tip'}`
    : v.kind === 'disagree' ? v.code
      : v.kind === 'accounted' ? `accounted, ${v.code}`
        : `not comparable, ${v.reason}`;
  const unsigned = v.unsignedDisagreements.length > 0 ? ` Unsigned fields that differ from the signed checkpoint (listed, not judged): ${v.unsignedDisagreements.join('; ')}.` : '';
  return `${indent}[${tag}] ${where}${flagWording(v.detail)}${unsigned}`;
}

function counted(c: { agree: number; disagree: number; accounted: number; notComparable: number }): string {
  return `agree ${c.agree}, disagree ${c.disagree}, accounted ${c.accounted}, not comparable ${c.notComparable}`;
}

/** A document of another chain, which only `--list-anchors` lists one by one. */
const elsewhere = (v: AnchorVerdict): boolean => v.kind === 'not_comparable' && v.reason === 'other_chain';

/**
 * The verdict lines, with the documents of other chains counted on one line
 * unless `listAll`. A bucket copy holds a document for every chain, so one
 * line each would bury the ones about this chain.
 */
export function anchorVerdictLines<V extends AnchorVerdict & { chainKey?: string | null }>(verdicts: readonly V[], indent: string, listAll: boolean): string[] {
  const other = listAll ? [] : verdicts.filter(elsewhere);
  const lines = verdicts.filter((v) => listAll || !elsewhere(v)).map((v) => verdictLine(v, indent, v.chainKey));
  if (other.length > 0) {
    const chains = new Set(other.map((v) => v.detail.match(/a checkpoint of chain ([0-9a-f-]{36})/i)?.[1] ?? v.source)).size;
    lines.push(`${indent}[not comparable, other_chain] ${other.length} document(s) are checkpoints of ${chains} other chain(s), not compared with this one (--list-anchors lists each)`);
  }
  return lines;
}

/** The anchor-bucket section of a dump's text report; empty when no `--anchor-doc` was given. */
export function dumpAnchorLines(anchors: DumpAnchorsReport | null, listAll = false): string[] {
  if (anchors === null) return [];
  const lines = ['', 'anchor bucket'];
  const total = anchors.verdicts.length;
  lines.push(`  documents   : ${total} (${counted(anchors.counts)})`);
  if (anchors.counts.agree + anchors.counts.disagree + anchors.counts.accounted === 0) {
    lines.push('  compared    : none: no document was compared with a chain, so this run holds nothing to the bucket');
  }
  lines.push(anchors.asOf === null
    ? '  read time   : none given; an anchor at or below a chain\'s last entry is judged, and one above it holds the verdict at not anchored (give --as-of, the time the dump was read, to judge it)'
    : `  read time   : --as-of ${anchors.asOf}; anchors signed after ${iso(anchors.judgedThroughIat)} are listed and not judged`);
  if (anchors.platformOpsHeld) {
    const verified = anchors.acknowledgements.filter((a) => a.state === 'verified').length;
    lines.push(`  lost history: ${anchors.acknowledgements.length} acknowledgement(s) on the platform-ops chain, ${verified} verified with their link by the walk`);
  } else {
    lines.push('  lost history: this dump holds no platform-ops chain (an org-scoped dump leaves it out), so no acknowledgement of lost history accounts for anything here, and anchors of chains outside the dump are not compared');
  }
  lines.push(...anchorVerdictLines(anchors.verdicts, '    ', listAll));
  return lines;
}

/** The checkpoint-coverage, acknowledgement, anchor and attestation lines of an export's text report. */
export function exportEvidenceLines(result: VerifyExportResult, listAll = false): string[] {
  const lines: string[] = [];
  const cov = result.checkpointCoverage;
  const against = result.checkpointEvidence.position === null ? 'the entries (the export embeds no checkpoint)' : 'the entries and the checkpoint';
  lines.push(`  coverage          : ${cov.applicability === 'applied' ? `${cov.checked.join(', ')} held to ${against}` : 'the export states none'}`);
  const acks = result.acknowledgedRewinds;
  if (acks.present > 0) {
    lines.push(`  lost history      : ${acks.verified}/${acks.present} acknowledgement(s) verified from their own envelopes; an acknowledgement's link in the platform-ops chain is established only by a dump of that chain`);
    lines.push(...acks.items.map((a) => `    [${a.state}] ${a.detail}`));
  }
  const given = result.suppliedAcknowledgements;
  if (given.present > 0) {
    lines.push(`  acknowledgements  : ${given.verified}/${given.present} given with --acknowledgements verified from their own envelopes; an acknowledgement's link in the platform-ops chain is established only by a dump of that chain`);
    lines.push(...given.items.map((a) => `    [${a.state}] ${a.detail}`));
  }
  const anchors = result.anchors;
  if (anchors.applicability === 'skipped_no_input') {
    lines.push('  anchors           : none given (--anchor-doc reads documents from the anchor bucket)');
  } else {
    const compared = anchors.counts.agree + anchors.counts.disagree + anchors.counts.accounted;
    lines.push(`  anchors           : ${anchors.verdicts.length} document(s): ${counted(anchors.counts)}${compared === 0 ? '; none was compared with the chain, so this run holds nothing to the bucket' : ''}; judged through iat ${iso(anchors.judgedThroughIat)}`);
    if (anchors.embeddedCheckpoint !== null) {
      const e = anchors.embeddedCheckpoint;
      lines.push(`    embedded checkpoint at pos ${e.position}: ${e.found === 'absent' ? 'no document given holds it' : `held by ${e.source ?? 'a document'} (${e.found === 'same_bytes' ? 'same envelope' : 'same tip, re-signed'})`}${e.objectKey === null ? '' : `; the Server's unsigned hint names ${e.objectKey}`}`);
    }
    lines.push(...anchorVerdictLines(anchors.verdicts, '    ', listAll));
    if (anchors.counts.disagree > 0 && acks.present === 0 && given.present === 0) {
      lines.push('    lost history: no acknowledgement is in reach. A rewind the operator acknowledged is a RESTORE_EPOCH entry on the platform-ops chain: give --acknowledgements with an /audit-export of a record the rewind covers (its checkpointEvidence lists it) or the pages of a bulk export walk under a platform key.');
    }
  }
  const att = result.attestations;
  if (att.entries.length > 0 || att.otherRecords.length > 0) {
    const held = att.entries.filter((e) => e.body === 'matched').length;
    lines.push(`  attestations      : ${att.entries.length} content-bound entr${att.entries.length === 1 ? 'y' : 'ies'}, ${held} body held to its signed contentHash${att.applicability === 'skipped_no_input' ? ' (--compliance-record supplies a body)' : ''}`);
    for (const e of att.entries) {
      lines.push(`    [${e.body}] ${e.detail}${e.serverContentBinding === null ? '' : ` The Server's own answer, unsigned and outside this verdict: contentBinding ${e.serverContentBinding}.`}`);
    }
    if (att.otherRecords.length > 0) {
      lines.push(`    ${att.otherRecords.length} compliance record(s) given with --compliance-record belong to another record, and were not held to this one:`);
    }
    for (const o of att.otherRecords) lines.push(`    [other record] compliance record ${o.id} belongs to record ${o.recordId}; not judged here`);
  }
  return lines;
}
