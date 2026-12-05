/**
 * The org-read log as the API serves it: a signed tree head, an inclusion
 * proof against one, or pages of the listings walked together. Detected by
 * document kind (verify-core's `orgReadDocumentKind`) before any other input
 * kind is tried, and verified by verify-core's `verifyOrgReadCheckpoint`,
 * `verifyOrgReadProof` and `verifyOrgReadLog`.
 */
import { existsSync, readFileSync, statSync } from 'node:fs';
import {
  orgReadDocumentKind,
  verifyOrgReadCheckpoint,
  verifyOrgReadLog,
  verifyOrgReadProof,
  type OrgReadCheckpointInput,
  type OrgReadCheckpointReport,
  type OrgReadCosignerKey,
  type OrgReadDumpRow,
  type OrgReadEntryInput,
  type OrgReadFinding,
  type OrgReadProofInput,
  type SuppliedKeyEntry,
  type VerifyOrgReadCheckpointResult,
  type VerifyOrgReadLogResult,
  type VerifyOrgReadOptions,
  type VerifyOrgReadProofResult,
} from '@agledger/verify-core';
import {
  cannotVerify,
  consequenceMark,
  exitCodeFor,
  flagWording,
  headline,
  keyTrustLines,
  keyTrustWithFlags,
  unwrapKeys,
  wrapped,
  type CliResult,
  type ParsedArgs,
} from './cli.js';

type DocumentKind = NonNullable<ReturnType<typeof orgReadDocumentKind>>;

/** One positional file, parsed, with the read-log document it holds. */
export interface ReadLogFile {
  path: string;
  kind: DocumentKind;
  value: unknown;
}

/**
 * The positional files as read-log documents, or null when any of them is
 * not one (a directory, an NDJSON page, an /audit-export), so the caller
 * tries the other input kinds as before.
 */
export function readLogFiles(targets: readonly string[]): ReadLogFile[] | null {
  const out: ReadLogFile[] = [];
  for (const path of targets) {
    try {
      if (!existsSync(path) || statSync(path).isDirectory()) return null;
      const value: unknown = JSON.parse(readFileSync(path, 'utf-8'));
      const kind = orgReadDocumentKind(value);
      if (kind === null) return null;
      out.push({ path, kind, value });
    } catch {
      return null;
    }
  }
  return out.length > 0 ? out : null;
}

const COSIGN_KEY_SHAPE =
  'Each --cosign-key is <witnessKeyId>=<key>: the witnessKeyId the tree head carries, then the witness public key as base64 SPKI DER (Ed25519, ECDSA P-256 or P-384, or ML-DSA).';

/** `--cosign-key` values into verify-core's list, or the usage-error message. */
export function parseCosignKeys(values: readonly string[]): OrgReadCosignerKey[] | string {
  const out: OrgReadCosignerKey[] = [];
  for (const value of values) {
    const at = value.indexOf('=');
    const keyId = at === -1 ? '' : value.slice(0, at).trim();
    const publicKey = at === -1 ? '' : value.slice(at + 1).trim();
    if (keyId === '' || publicKey === '') return `Invalid --cosign-key ${JSON.stringify(value)}: ${COSIGN_KEY_SHAPE}`;
    out.push({ keyId, publicKey });
  }
  return out;
}

/** The flags that read nothing in a read-log run, named for the error. */
function inapplicableFlags(parsed: ParsedArgs): string[] {
  const given: Array<[boolean, string]> = [
    [parsed.requireKeyId !== null, '--require-key-id'],
    [parsed.requireSuppliedKeys, '--require-supplied-keys'],
    [parsed.agentKeys !== null, '--agent-keys'],
    [parsed.federationKeys.length > 0, '--federation-key'],
    [parsed.federationKeyHistories.length > 0, '--federation-key-history'],
    [parsed.allowAfterRetirement, '--allow-after-retirement'],
    [parsed.expectedEntryCount !== null, '--expected-entry-count'],
    [parsed.anchorDocs.length > 0, '--anchor-doc'],
    [parsed.asOf !== null, '--as-of'],
    [parsed.complianceRecords.length > 0, '--compliance-record'],
    [parsed.checkpoints.length > 0, '--checkpoints'],
  ];
  return given.filter(([on]) => on).map(([, flag]) => flag);
}

/** The read-log flags, named when given to a run that is not a read-log one. */
export function readLogFlagsGiven(parsed: ParsedArgs): string[] {
  const given: Array<[boolean, string]> = [
    [parsed.proof !== null, '--proof'],
    [parsed.leaf !== null, '--leaf'],
    [parsed.cosignKeys.length > 0, '--cosign-key'],
    [parsed.requireCosignature, '--require-cosignature'],
  ];
  return given.filter(([on]) => on).map(([, flag]) => flag);
}

/** The option names verify-core's read-log details use, as this CLI's flags. */
function readLogWording(text: string): string {
  return flagWording(text)
    .replaceAll('(publicKeys: the /v1/verification-keys document)', '(--keys: the GET /v1/verification-keys document)')
    .replaceAll(/\bpublicKeys\b/g, '--keys')
    .replaceAll(/\bcosignerKeys\b/g, '--cosign-key')
    .replaceAll(/\brequireCosignature\b/g, '--require-cosignature');
}

function worded<R extends { findings: OrgReadFinding[]; brokenAt?: OrgReadFinding; keyTrust: VerifyOrgReadCheckpointResult['keyTrust'] }>(result: R): R {
  const finding = (f: OrgReadFinding): OrgReadFinding => ({ ...f, detail: readLogWording(f.detail) });
  return {
    ...result,
    findings: result.findings.map(finding),
    ...(result.brokenAt !== undefined ? { brokenAt: finding(result.brokenAt) } : {}),
    keyTrust: keyTrustWithFlags(result.keyTrust),
  };
}

/** An input file this run cannot read as what its flag names: no verdict. */
class ReadLogInputError extends Error {}

function readJson(path: string, flag: string): unknown {
  try {
    return JSON.parse(readFileSync(path, 'utf-8')) as unknown;
  } catch (err) {
    throw new ReadLogInputError(`Cannot read ${flag} ${path}: ${(err as Error).message}`);
  }
}

/** The leaf `--leaf` names: one row, or the row at the proof's index on a page. */
function leafOf(value: unknown, path: string, leafIndex: unknown): OrgReadEntryInput | OrgReadDumpRow {
  const kind = orgReadDocumentKind(value);
  if (kind === 'org-read-entry') return value as OrgReadEntryInput | OrgReadDumpRow;
  if (kind === 'org-read-entries') {
    const rows: unknown[] = Array.isArray(value) ? (value as unknown[]) : (value as { data: unknown[] }).data;
    const row = rows.find((r) => orgReadDocumentKind(r) === 'org-read-entry' && ((r as { leafIndex?: unknown }).leafIndex ?? (r as { leaf_index?: unknown }).leaf_index) === leafIndex);
    if (row === undefined) throw new ReadLogInputError(`--leaf ${path} is a page of GET /v1/audit/org-reads with no row at leaf index ${String(leafIndex)}, the index the proof is for.`);
    return row as OrgReadEntryInput;
  }
  throw new ReadLogInputError(`--leaf ${path} is not a row of GET /v1/audit/org-reads (nor a dump's org_admin_reads row), nor a page of them.`);
}

const STATE_WORDS: Record<OrgReadCheckpointReport['state'], string> = {
  verified: 'verified',
  unsigned: 'UNSIGNED, written before the install began signing; it holds nothing',
  failed: 'FAILED',
  not_checked: 'NOT CHECKED (this host could not compute its algorithm)',
};

function treeHeadLines(cp: OrgReadCheckpointReport): string[] {
  const cos = cp.cosignature;
  const cosLine =
    cos.state === 'absent'
      ? 'none'
      : `${cos.state === 'verified' ? 'verified' : cos.state === 'failed' ? 'FAILED' : cos.state === 'no_key' ? 'not checked (no --cosign-key for its witnessKeyId)' : 'NOT CHECKED'} (witness ${String(cos.witnessKeyId)}${cos.witnessCosignedAt === null ? '' : `, co-signed ${cos.witnessCosignedAt}`})`;
  return [
    `  org               : ${String(cp.orgId)}`,
    `  tree head         : ${String(cp.id)}, size ${String(cp.treeSize)}, root ${String(cp.rootHash)}`,
    `  signature         : ${STATE_WORDS[cp.state]}${cp.signingKeyId === null ? '' : ` (key ${cp.signingKeyId}${cp.signedIat === null ? '' : `, signed iat ${cp.signedIat}`})`}`,
    `  co-signature      : ${cosLine}`,
  ];
}

function tailLines(result: { verdict: VerifyOrgReadCheckpointResult['verdict']; valid: boolean; keyTrust: VerifyOrgReadCheckpointResult['keyTrust']; uncomputable: VerifyOrgReadCheckpointResult['uncomputable']; findings: OrgReadFinding[]; brokenAt?: OrgReadFinding }): string[] {
  const mark = consequenceMark(result.verdict, result.keyTrust, result.valid, result.uncomputable);
  const lines = ['  key anchoring', ...keyTrustLines(result.keyTrust, '    ', mark)];
  if (result.brokenAt !== undefined) {
    lines.push(...wrapped(`broken at: [${result.brokenAt.code}] ${result.brokenAt.detail}`, '  '));
  }
  const rest = result.findings.filter((f) => f !== result.brokenAt && !(f.code === result.brokenAt?.code && f.detail === result.brokenAt.detail));
  if (rest.length > 0) {
    lines.push(`  findings          : ${result.findings.length}`);
    for (const f of rest) lines.push(...wrapped(`[${f.code}] ${f.detail}`, '    '));
  }
  return lines;
}

export function formatCheckpointText(result: VerifyOrgReadCheckpointResult): string {
  return [...headline(result.verdict, 'org-read tree head', result.keyTrust, result.valid, result.uncomputable), '', ...treeHeadLines(result.checkpoint), ...tailLines(result)].join('\n');
}

export function formatProofText(result: VerifyOrgReadProofResult): string {
  const leaf = result.leaf;
  const hashMismatch = result.findings.some((f) => f.code === 'TENANT_READ_LEAF_HASH_MISMATCH');
  const from =
    leaf.source === 'envelope' && hashMismatch
      ? `the dump row's envelope: its bytes do not hash to the leaf hash served beside it, so its signature was not checked and its columns are NOT bound`
      : leaf.source === 'envelope'
      ? `the dump row's envelope: leaf hash recomputed from its bytes, signature ${leaf.signature === 'verified' ? 'verified' : leaf.signature === 'unsigned' ? 'absent (written before signing began)' : leaf.signature === 'failed' ? 'FAILED' : 'NOT CHECKED'}, columns ${leaf.fieldsBound ? 'held to its signed claim' : 'NOT bound'}`
      : leaf.source === 'entry'
        ? 'the listing row: its leaf hash is placed in the tree, and its other columns (record, reader, time, context) are bound to nothing signed, since the listing serves no envelope'
        : 'the proof alone: its leafHash is placed in the tree, and no row was given';
  return [
    ...headline(result.verdict, 'org-read inclusion proof', result.keyTrust, result.valid, result.uncomputable),
    '',
    ...treeHeadLines(result.checkpoint),
    `  leaf              : index ${String(leaf.leafIndex)}, hash ${String(leaf.leafHash)}`,
    ...wrapped(`from ${from}`, '                      '),
    `  inclusion         : ${result.inclusion === 'included' ? `included: the audit path walks the leaf to the tree head's signed root` : 'FAILED'}`,
    ...tailLines(result),
  ].join('\n');
}

export function formatLogText(result: VerifyOrgReadLogResult): string {
  const l = result.leaves;
  const leaves =
    l.held === 0
      ? 'none given'
      : `${l.held} held, index ${String(l.firstIndex)} to ${String(l.lastIndex)}${l.fromZero ? ' (from 0)' : ' (NOT from 0, so no root is recomputed)'}; ${l.withEnvelope} with envelope, ${l.signed} signed`;
  const lines = [
    ...headline(result.verdict, 'org-read log', result.keyTrust, result.valid, result.uncomputable),
    '',
    `  org               : ${String(result.orgId)}`,
    `  leaves            : ${leaves}`,
    `  leaf columns      : ${result.fieldsBound ? 'every leaf carried its envelope, and its columns are held to its signed claim' : 'bound to nothing signed for a listing row (the listing serves no envelope); a dump row carries one'}`,
    `  tree heads        : ${result.checkpoints.length}`,
  ];
  for (const cp of result.checkpoints) {
    lines.push(`    size ${String(cp.treeSize)} ${String(cp.id)}: signature ${STATE_WORDS[cp.state]}; ${cp.leaves === 'root_recomputed' ? 'root recomputed from the leaves' : cp.leaves === 'root_mismatch' ? 'ROOT MISMATCH' : 'root not compared'}`);
    lines.push(...wrapped(cp.detail, '      '));
  }
  lines.push(`  held to           : ${result.heldTo.by === 'signed_checkpoint' ? `signed tree head ${String(result.heldTo.checkpointId)} at size ${String(result.heldTo.treeSize)}` : 'the listing alone'}`);
  lines.push(...wrapped(result.heldTo.detail, '                      '));
  lines.push(...tailLines(result));
  return lines.join('\n');
}

/**
 * Verify the read-log documents named on the command line. `trustAnchors`
 * and `distrustedKeys` are parsed by the caller, as for every other input.
 */
export function verifyReadLogCli(files: ReadLogFile[], parsed: ParsedArgs, pins: { trustAnchors: string[]; distrustedKeys: VerifyOrgReadOptions['distrustedKeys'] }): CliResult {
  const format = parsed.reportFormat;
  const stray = inapplicableFlags(parsed);
  if (stray.length > 0) {
    return cannotVerify(`${stray.join(', ')} ${stray.length === 1 ? 'does' : 'do'} not apply to the org-read log. It takes --keys, --trust-anchor, --distrusted-key, --cosign-key, --require-cosignature, --proof and --leaf.`, format);
  }
  const cosignerKeys = parseCosignKeys(parsed.cosignKeys);
  if (typeof cosignerKeys === 'string') return cannotVerify(cosignerKeys, format);

  let publicKeys: Record<string, string> | ReadonlyArray<SuppliedKeyEntry> | undefined;
  if (parsed.keys !== null) {
    try {
      publicKeys = unwrapKeys(readJson(parsed.keys, '--keys file'));
    } catch (err) {
      return cannotVerify((err as Error).message, format);
    }
  }
  const options: VerifyOrgReadOptions = {
    ...(publicKeys !== undefined ? { publicKeys } : {}),
    trustAnchors: pins.trustAnchors,
    ...(pins.distrustedKeys !== undefined && pins.distrustedKeys.length > 0 ? { distrustedKeys: pins.distrustedKeys } : {}),
    ...(cosignerKeys.length > 0 ? { cosignerKeys } : {}),
    ...(parsed.requireCosignature ? { requireCosignature: true } : {}),
  };
  const anyCheckpoint = files.some((f) => f.kind === 'org-read-checkpoint' || f.kind === 'org-read-checkpoints');
  if (anyCheckpoint && publicKeys === undefined) {
    return cannotVerify('A tree head of the org-read log carries no key of its own: pass --keys with the GET /v1/verification-keys document, and pin it with --trust-anchor.', format);
  }

  const proofFile = files.find((f) => f.kind === 'org-read-proof');
  if (proofFile !== undefined) {
    return cannotVerify(`${proofFile.path} is an inclusion proof. Give the tree head it is for as the target and the proof with --proof: agledger-verify <checkpoint.json> --proof ${proofFile.path} --leaf <entry.json> --keys <keys.json>.`, format);
  }

  const single = files.length === 1 && files[0]?.kind === 'org-read-checkpoint' ? files[0] : null;
  if (single === null && (parsed.proof !== null || parsed.leaf !== null)) {
    return cannotVerify('--proof and --leaf go with one tree head as the target: agledger-verify <checkpoint.json> --proof <proof.json> [--leaf <entry.json>].', format);
  }
  if (parsed.leaf !== null && parsed.proof === null) {
    return cannotVerify('--leaf names the leaf an inclusion proof is walked from: give the proof with --proof.', format);
  }

  try {
    if (single !== null && parsed.proof !== null) {
      const proof = readJson(parsed.proof, '--proof');
      if (orgReadDocumentKind(proof) !== 'org-read-proof') {
        return cannotVerify(`--proof ${parsed.proof} is not an inclusion proof (GET /v1/audit/org-reads/checkpoints/{id}/proof).`, format);
      }
      const leaf = parsed.leaf === null ? null : leafOf(readJson(parsed.leaf, '--leaf'), parsed.leaf, (proof as OrgReadProofInput).leafIndex);
      const result = worded(verifyOrgReadProof(proof as OrgReadProofInput, single.value as OrgReadCheckpointInput, leaf, options));
      return done({ kind: 'org-read-proof', ...result }, formatProofText(result), result.verdict, pins.trustAnchors.length > 0, format);
    }
    if (single !== null) {
      const result = worded(verifyOrgReadCheckpoint(single.value as OrgReadCheckpointInput, options));
      return done({ kind: 'org-read-checkpoint', ...result }, formatCheckpointText(result), result.verdict, pins.trustAnchors.length > 0, format);
    }
    const entries = files.filter((f) => f.kind === 'org-read-entries' || f.kind === 'org-read-entry').map((f) => f.value);
    const checkpoints = files.filter((f) => f.kind === 'org-read-checkpoints' || f.kind === 'org-read-checkpoint').map((f) => f.value);
    const result = worded(verifyOrgReadLog(entries as Parameters<typeof verifyOrgReadLog>[0], checkpoints as Parameters<typeof verifyOrgReadLog>[1], options));
    return done({ kind: 'org-read-log', ...result }, formatLogText(result), result.verdict, pins.trustAnchors.length > 0, format);
  } catch (err) {
    if (err instanceof TypeError || err instanceof ReadLogInputError) return cannotVerify(readLogWording(err.message), format);
    throw err;
  }
}

function done(body: { kind: string; verdict: string }, text: string, verdict: VerifyOrgReadCheckpointResult['verdict'], pinned: boolean, format: ParsedArgs['reportFormat']): CliResult {
  const { kind, verdict: v, ...rest } = body;
  const stdout = format === 'json' ? `${JSON.stringify({ kind, verdict: v, ...rest }, null, 2)}\n` : `${text}\n`;
  return { exitCode: exitCodeFor(verdict, pinned), stdout, stderr: '' };
}

