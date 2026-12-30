/**
 * CLI entrypoint, parsed and tested separately from main() so the unit test
 * can exercise the formatting paths without spawning a child process.
 *
 * Auto-detects the input kind from the positional arguments:
 *   - page files of the bulk or schema-chain export, or a directory of them
 *                  -> bulk.ts -> verifyBulkExport / verifySchemaChainExport
 *   - a directory  -> full-vault NDJSON dump  -> loadDump + verifyDump
 *   - the org-read log's documents (a tree head, pages of its listings)
 *                  -> read-log-cli.ts -> verifyOrgReadCheckpoint /
 *                     verifyOrgReadProof / verifyOrgReadLog (verify-core)
 *   - a file       -> parse JSON (an HTML export: the JSON it embeds); if it
 *                     carries `exportMetadata` it is a single `/audit-export`
 *                     document -> verifyAuditExport (verify-core)
 *
 * Exit codes distinguish the two ways this can end badly, because they mean
 * opposite things to an audit gate:
 *
 *   0  verified, no failures (trusted with a --trust-anchor, flagged
 *      as not anchored without one)
 *   1  VERIFICATION FAILED, the chain or log does not hold up
 *   2  NO VERDICT, the input could not be read or parsed at all,
 *      or this Node.js is older than the floor and nothing was checked
 *   3  NOT ANCHORED, a --trust-anchor was given and did not anchor the run
 *   4  COULD NOT VERIFY, the input was read, this host refused to compute
 *      some of its signatures under algorithms this build supports, and it
 *      would be valid had those checks verified (under a pin this host
 *      computes, a key is trusted only through signatures this host
 *      computed); no entry was refuted
 *
 * Collapsing those into a single nonzero code is what made an oversized vault
 * look like a tamper alarm. A gate wired to "nonzero means the chain is broken"
 * must be able to tell "the evidence is bad" from "I never saw the evidence",
 * and from "I could not check the evidence here".
 *
 * Text by default; `--report-format json` emits a single JSON object (not
 * NDJSON), including for input errors, so a machine consumer always gets
 * parseable output.
 */
import { existsSync, readFileSync, statSync } from 'node:fs';
import { embeddedAuditExportJson, looksLikeHtml } from './html-export.js';
import {
  NOT_A_RECORD_EXPORT,
  auditVaultExportKind,
  buildAgentKeyRegistry,
  uncomputableNote,
  unverifiableDetail,
  assertNotPinnedAndDistrusted,
  parseDistrustedKeys,
  parseTrustAnchors,
  pinPredatesDetail,
  verifyAuditExport,
  verifyPermitEvidence,
  isPermitExport,
  type PermitEvidence,
  type PermitEvidenceActor,
  normalizeFederationKey,
  type AccountedEntry,
  type FederationKeyEntry,
  type FederationKeyHistoryDocument,
  type AgentPublicKeyJwk,
  type AnchorDocumentInput,
  type CheckApplicability,
  type ComplianceRecordInput,
  type DistrustedKey,
  type KeyTrustReport,
  type VerdictCap,
  type RecordAuditExportInput,
  type SuppliedKeyEntry,
  type Uncomputable,
  type VerifyExportResult,
  belowFloorNotice,
  runtimeBelowFloor,
} from '@agledger/verify-core';
import { DumpReadError } from './loader.js';
import { acknowledgementRefusal, checkAsOf, dumpAnchorLines, exportEvidenceLines, loadAcknowledgements, type AcknowledgementFiles, loadAnchorDocuments, loadComplianceRecords } from './anchor-inputs.js';
import { verifyDumpStreaming } from './verify-dir.js';
import { exportWalkFiles, verifyWalkCli } from './bulk.js';
import { readLogFiles, readLogFlagsGiven, verifyReadLogCli } from './read-log-cli.js';
import type { Failure, Verdict, VerifyReport } from './types.js';

/** Verified, no failures. The report's verdict says whether keys were anchored. */
export const EXIT_OK = 0;
/** The target was read and verified, and it does not hold up. */
export const EXIT_VERIFICATION_FAILED = 1;
/** The target could not be read, parsed, or addressed at all. No verdict was
 *  reached, which is NOT the same as a failed verdict. */
export const EXIT_CANNOT_VERIFY = 2;

/** A --trust-anchor was given and the run did not anchor to it: nothing failed
 *  without the pin, or the pin is a classical key from before the Server moved
 *  to ML-DSA and nothing failed with the keys it handed over to pinned beside
 *  it. Not tampering evidence, and not a pass: the pin the caller asked for was
 *  not met. */
export const EXIT_NOT_ANCHORED = 3;

/** The input was read, and it would be valid had the signature checks this
 *  host refused, under algorithms this build supports, verified: nothing was
 *  refuted, and the refused signatures were not verified. Not tampering
 *  evidence, and not a pass. */
export const EXIT_UNVERIFIABLE = 4;

const EXIT_BY_VERDICT: Readonly<Record<Verdict, number>> = {
  trusted: EXIT_OK,
  unanchored: EXIT_OK,
  unverifiable: EXIT_UNVERIFIABLE,
  failed: EXIT_VERIFICATION_FAILED,
};

/** A plain run with no pin keeps exiting 0 when unanchored; one that supplied
 *  a pin and did not anchor to it does not. */
export function exitCodeFor(verdict: Verdict, trustAnchorsGiven: boolean): number {
  if (verdict === 'unanchored' && trustAnchorsGiven) return EXIT_NOT_ANCHORED;
  return EXIT_BY_VERDICT[verdict];
}

/** Machine-readable shape emitted under `--report-format json` when no verdict
 *  could be reached. Distinguishable from a VerifyReport by the `error` key. */
export interface CannotVerifyReport {
  ok: false;
  /**
   * `input`: the input could not be read or parsed. `runtime`: this Node.js is
   * older than the floor and nothing was checked.
   * `code` names the reason where it has one, as `agledger verify` does:
   * `EMPTY_WALK` for an export walk that holds no entries.
   */
  error: { kind: 'input' | 'runtime'; message: string; code?: 'EMPTY_WALK'; nodeVersion?: string; floor?: string };
}

export interface ParsedArgs {
  target: string | null;
  /** Every positional argument, in the order given; more than one names the page files of an export walk. */
  targets: string[];
  reportFormat: 'text' | 'json';
  showHelp: boolean;
  showVersion: boolean;
  keys: string | null;
  requireKeyId: string | null;
  requireSuppliedKeys: boolean;
  agentKeys: string | null;
  /** `--trust-anchor` values, in the order given. */
  trustAnchors: string[];
  /** `--distrusted-key` values, one entry each, in the order given. */
  distrustedKeys: string[];
  /** `--federation-key` values, `<hubId>=<base64 key>` each, in the order given. */
  federationKeys: string[];
  /** `--federation-key-history` paths, each a peer's key-history document, in the order given. */
  federationKeyHistories: string[];
  /** `--allow-after-retirement`: accept and count a peer message signed after its key's retirement. */
  allowAfterRetirement: boolean;
  /** `--expected-entry-count`: the number of entries an /audit-export must hold, supplied out of band. */
  expectedEntryCount: number | null;
  /** `--anchor-doc` paths, each an anchor document file or a directory of them. */
  anchorDocs: string[];
  /** `--as-of`: when the dump, export or last page of a walk was read, RFC 3339. */
  asOf: string | null;
  /** `--acknowledgements` paths, each a file or directory holding acknowledgements of lost history. */
  acknowledgements: string[];
  /** `--list-anchors`: list every anchor document's line, those of other chains included. */
  listAnchors: boolean;
  /** `--compliance-record` paths, each a compliance record response. */
  complianceRecords: string[];
  /** `--checkpoints` paths, each a GET /v1/audit-vault/checkpoints page or an array of pages. */
  checkpoints: string[];
  /** `--proof`: an org-read inclusion proof, verified against the tree head given as the target. */
  proof: string | null;
  /** `--leaf`: the org-read leaf the proof is walked from (a listing row, a dump row, or a page holding it). */
  leaf: string | null;
  /** `--cosign-key` values, `<witnessKeyId>=<base64 SPKI>` each, in the order given. */
  cosignKeys: string[];
  /** `--require-cosignature`: a tree head with no verified witness co-signature fails. */
  requireCosignature: boolean;
}

export function parseArgs(argv: readonly string[]): ParsedArgs {
  const out: ParsedArgs = {
    target: null,
    targets: [],
    reportFormat: 'text',
    showHelp: false,
    showVersion: false,
    keys: null,
    requireKeyId: null,
    requireSuppliedKeys: false,
    agentKeys: null,
    trustAnchors: [],
    distrustedKeys: [],
    federationKeys: [],
    federationKeyHistories: [],
    allowAfterRetirement: false,
    expectedEntryCount: null,
    anchorDocs: [],
    asOf: null,
    acknowledgements: [],
    listAnchors: false,
    complianceRecords: [],
    checkpoints: [],
    proof: null,
    leaf: null,
    cosignKeys: [],
    requireCosignature: false,
  };
  const entryCount = (value: string): number => {
    if (!/^\d+$/.test(value) || !Number.isSafeInteger(Number(value))) {
      throw new Error(`--expected-entry-count must be a non-negative integer (got ${value})`);
    }
    return Number(value);
  };
  const takeValue = (flag: string, next: string | undefined): string => {
    if (next === undefined || next.startsWith('-')) {
      throw new Error(`${flag} requires a value (got ${next ?? 'nothing'})`);
    }
    return next;
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg) continue;
    if (arg === '--help' || arg === '-h') {
      out.showHelp = true;
    } else if (arg === '--version' || arg === '-V') {
      out.showVersion = true;
    } else if (arg === '--report-format' || arg === '-f') {
      const next = argv[i + 1];
      if (next !== 'json' && next !== 'text') {
        throw new Error(`--report-format must be "json" or "text" (got ${next ?? 'nothing'})`);
      }
      out.reportFormat = next;
      i++;
    } else if (arg.startsWith('--report-format=')) {
      const value = arg.slice('--report-format='.length);
      if (value !== 'json' && value !== 'text') {
        throw new Error(`--report-format must be "json" or "text" (got ${value})`);
      }
      out.reportFormat = value;
    } else if (arg === '--keys' || arg === '-k') {
      out.keys = takeValue('--keys', argv[i + 1]);
      i++;
    } else if (arg.startsWith('--keys=')) {
      out.keys = arg.slice('--keys='.length);
      if (!out.keys) throw new Error('--keys requires a value');
    } else if (arg === '--require-key-id') {
      out.requireKeyId = takeValue('--require-key-id', argv[i + 1]);
      i++;
    } else if (arg.startsWith('--require-key-id=')) {
      out.requireKeyId = arg.slice('--require-key-id='.length);
      if (!out.requireKeyId) throw new Error('--require-key-id requires a value');
    } else if (arg === '--agent-keys') {
      out.agentKeys = takeValue('--agent-keys', argv[i + 1]);
      i++;
    } else if (arg.startsWith('--agent-keys=')) {
      out.agentKeys = arg.slice('--agent-keys='.length);
      if (!out.agentKeys) throw new Error('--agent-keys requires a value');
    } else if (arg === '--trust-anchor') {
      out.trustAnchors.push(takeValue('--trust-anchor', argv[i + 1]));
      i++;
    } else if (arg.startsWith('--trust-anchor=')) {
      const value = arg.slice('--trust-anchor='.length);
      if (!value) throw new Error('--trust-anchor requires a value');
      out.trustAnchors.push(value);
    } else if (arg === '--distrusted-key') {
      out.distrustedKeys.push(takeValue('--distrusted-key', argv[i + 1]));
      i++;
    } else if (arg.startsWith('--distrusted-key=')) {
      const value = arg.slice('--distrusted-key='.length);
      if (!value) throw new Error('--distrusted-key requires a value');
      out.distrustedKeys.push(value);
    } else if (arg === '--federation-key-history') {
      out.federationKeyHistories.push(takeValue('--federation-key-history', argv[i + 1]));
      i++;
    } else if (arg.startsWith('--federation-key-history=')) {
      const value = arg.slice('--federation-key-history='.length);
      if (!value) throw new Error('--federation-key-history requires a value');
      out.federationKeyHistories.push(value);
    } else if (arg === '--federation-key') {
      out.federationKeys.push(takeValue('--federation-key', argv[i + 1]));
      i++;
    } else if (arg.startsWith('--federation-key=')) {
      const value = arg.slice('--federation-key='.length);
      if (!value) throw new Error('--federation-key requires a value');
      out.federationKeys.push(value);
    } else if (arg === '--distrusted-keys' || arg.startsWith('--distrusted-keys=')) {
      throw new Error(PLURAL_DISTRUSTED);
    } else if (arg === '--allow-after-retirement') {
      out.allowAfterRetirement = true;
    } else if (arg === '--expected-entry-count') {
      out.expectedEntryCount = entryCount(takeValue('--expected-entry-count', argv[i + 1]));
      i++;
    } else if (arg.startsWith('--expected-entry-count=')) {
      out.expectedEntryCount = entryCount(arg.slice('--expected-entry-count='.length));
    } else if (arg === '--anchor-doc' || arg.startsWith('--anchor-doc=')) {
      const value = arg === '--anchor-doc' ? takeValue('--anchor-doc', argv[++i]) : arg.slice('--anchor-doc='.length);
      if (!value) throw new Error('--anchor-doc requires a value');
      out.anchorDocs.push(value);
    } else if (arg === '--as-of' || arg.startsWith('--as-of=')) {
      const value = arg === '--as-of' ? takeValue('--as-of', argv[++i]) : arg.slice('--as-of='.length);
      if (!value) throw new Error('--as-of requires a value');
      out.asOf = value;
    } else if (arg === '--acknowledgements' || arg.startsWith('--acknowledgements=')) {
      const value = arg === '--acknowledgements' ? takeValue('--acknowledgements', argv[++i]) : arg.slice('--acknowledgements='.length);
      if (!value) throw new Error('--acknowledgements requires a value');
      out.acknowledgements.push(value);
    } else if (arg === '--list-anchors') {
      out.listAnchors = true;
    } else if (arg === '--compliance-record' || arg.startsWith('--compliance-record=')) {
      const value = arg === '--compliance-record' ? takeValue('--compliance-record', argv[++i]) : arg.slice('--compliance-record='.length);
      if (!value) throw new Error('--compliance-record requires a value');
      out.complianceRecords.push(value);
    } else if (arg === '--checkpoints' || arg.startsWith('--checkpoints=')) {
      const value = arg === '--checkpoints' ? takeValue('--checkpoints', argv[++i]) : arg.slice('--checkpoints='.length);
      if (!value) throw new Error('--checkpoints requires a value');
      out.checkpoints.push(value);
    } else if (arg === '--proof' || arg.startsWith('--proof=')) {
      const value = arg === '--proof' ? takeValue('--proof', argv[++i]) : arg.slice('--proof='.length);
      if (!value) throw new Error('--proof requires a value');
      out.proof = value;
    } else if (arg === '--leaf' || arg.startsWith('--leaf=')) {
      const value = arg === '--leaf' ? takeValue('--leaf', argv[++i]) : arg.slice('--leaf='.length);
      if (!value) throw new Error('--leaf requires a value');
      out.leaf = value;
    } else if (arg === '--cosign-key' || arg.startsWith('--cosign-key=')) {
      const value = arg === '--cosign-key' ? takeValue('--cosign-key', argv[++i]) : arg.slice('--cosign-key='.length);
      if (!value) throw new Error('--cosign-key requires a value');
      out.cosignKeys.push(value);
    } else if (arg === '--require-cosignature') {
      out.requireCosignature = true;
    } else if (arg === '--require-supplied-keys') {
      out.requireSuppliedKeys = true;
    } else if (arg === '--require-out-of-band-keys') {
      throw new Error('--require-out-of-band-keys is now --require-supplied-keys: a key fetched from the Server is supplied, not independent of it. Pin --trust-anchor for that.');
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown flag: ${arg}`);
    } else {
      out.target ??= arg;
      out.targets.push(arg);
    }
  }
  return out;
}

const PLURAL_DISTRUSTED =
  '--distrusted-keys is now --distrusted-key, given once per key: --distrusted-key sha256:<hex>[@<RFC 3339 instant>].';

export const HELP_TEXT = `agledger-verify: offline verifier for AGLedger audit chains

Usage:
  agledger-verify <target>... [--trust-anchor sha256:<hex>]...
                  [--distrusted-key sha256:<hex>[@<instant>]]...
                  [--agent-keys <file>]
                  [--federation-key <hubId>=<key>]...
                  [--federation-key-history <file>]...
                  [--allow-after-retirement]
                  [--expected-entry-count <n>]
                  [--anchor-doc <file|dir>]... [--as-of <instant>]
                  [--acknowledgements <file|dir>]... [--list-anchors]
                  [--checkpoints <file>]...
                  [--compliance-record <file>]...
                  [--report-format text|json]
                  [--keys <file>] [--require-key-id <id>]
                  [--require-supplied-keys]
  agledger-verify <checkpoint.json> --keys <file>
                  [--trust-anchor sha256:<hex>]...
                  [--proof <proof.json> [--leaf <entry.json>]]
                  [--cosign-key <witnessKeyId>=<key>]... [--require-cosignature]
  agledger-verify <org-reads.json>... <checkpoints.json>... --keys <file>
                  [--trust-anchor sha256:<hex>]...

<target> is auto-detected:
  - a directory: a full-vault NDJSON dump (audit_vault.ndjson + the five
    companion files) verified with the full-installation dump verifier.
  - a file: a single /audit-export document (object with exportMetadata +
    entries) verified with the per-record export verifier. The HTML export
    (?format=html) is read from the JSON it embeds.
  - the pages of a walk of GET /v1/audit-vault/export (the bulk export) or
    GET /v1/audit-vault/schema-chain/export: one or more page files, JSON or
    NDJSON (?format=ndjson), or a directory holding them and no
    audit_vault.ndjson. A walk is the pages of one query, the last with a
    null nextCursor; save each page to its own file. The pages are put in
    walk order whatever the files are named or the order they are given in
    (see below).
  - the org-read log, as GET /v1/audit/org-reads and its checkpoints serve
    it (see "The org-read log" below).
Several targets are read only as the pages of one walk. Record exports and
dumps are verified one per run; a run given several of them, or a mix, is
exit 2 naming every target it refuses and every one that is missing.

A walk is verified chain by chain, each chain as a per-record export of its
entries would be, with the keys every page carries merged; bytes that differ
between pages under one id fail EXPORT_PAGE_CONFLICT. A chain the walk holds
from position 1 to the end of the walk gets the full verdict. A chain it
holds from a later position (a from filter, or a walk begun past its first
page), one in a walk that stops before its end (a last page with a
nextCursor, a held-back page, pages missing or from another query), and
every chain of a query with a to bound, is held in part: its entries and
links are verified and it reads VERIFIED, NOT ANCHORED at best.

Each page from Server 4.0.0 states the cursor it was requested with
(exportMetadata.cursor: null on the first page, page N's nextCursor on page
N+1), and pages that all state it are put in walk order by it. Pages that
state none (a Server before 4.0.0) are put in walk order by what they hold
(entry id on the bulk export, chain position on the schema chain; a page
with no entry, as a held-back retry can be, after the page whose nextCursor
it carries). The walk line says whether the walk ends at a null nextCursor
and holds together up to it: the first page requested with no cursor, each
later one with the nextCursor of the page before it, no page overlapping
another, no chain starting above position 1 on a walk with no from bound.
One that does not reads VERIFIED, NOT ANCHORED at best, whatever holds its
chains, and each reason is listed. The cursors are unsigned: a page removed
with every cursor rewritten to hide it shows where something signed names
what it held: a chain that starts above position 1, a gap inside a chain,
or a --checkpoints listing or --anchor-doc document of a chain the walk
holds no entry of. On a bulk walk such a checkpoint is held to the walk's
query (the chain set line): inside it and signed before the read, it fails
CHECKPOINT_ROW_MISSING or ANCHOR_CHAIN_CUT; outside it (another org's or
record's chain, a schema chain) it is not compared; one the walk cannot
place either way holds it at VERIFIED, NOT ANCHORED. The schema
chain is also held to the org id its entries sign and to the checkpoint key
derived from it, and a whole walk to its first page's total and checkpoint.
Each page states when the Server read it (exportMetadata.exportDate): a
batched entry served on a page without its inclusion proof reads as waiting
for its batch head when written within 300 seconds before that page's read
time, and fails BATCH_UNATTESTED when written earlier. A schema-chain row's
payload key that its statement does not sign and the Server does not write
unsigned fails CHAIN_PAYLOAD_BINDING_MISMATCH; the unsigned ones are listed
in a note. The verdict is the worst chain's. A walk that holds no entries is
exit 2 (EMPTY_WALK).

A result that would read trusted with nothing failed reads VERIFIED, NOT
ANCHORED when something given cannot be judged without more input; the
report lists each reason under "not anchored because" (JSON capped):
walk_not_read_to_end, chain_set_undecided, or read_time_not_given (an
anchor or listed checkpoint above the last entry held, with no --as-of).

The org-read log (every read an org admin makes of another party's record,
a leaf of a per-org RFC 9162 Merkle tree under signed tree heads):
  - one tree head (an item of GET /v1/audit/org-reads/checkpoints, or the
    POST .../checkpoints/{id}/cosign response): its signed claim is held to
    the tree size, root, org, log, key id and checkpointAt served beside it,
    and its signature to the key --keys gives, walked from --trust-anchor,
    inside the key's window at checkpointAt.
  - with --proof (GET .../checkpoints/{id}/proof?leaf=<n>): the proof is
    held to that tree head, and its audit path walked from the leaf to the
    signed root. --leaf names the leaf: a row of GET /v1/audit/org-reads (or a
    page holding the row at the proof's index), whose leaf hash is placed in
    the tree and whose other columns are bound to nothing signed, since the
    listing serves no envelope; or a dump's org_admin_reads row as JSON, whose
    leaf hash is recomputed from its envelope bytes and whose columns are held
    to its signed claim. Without --leaf the proof's own leafHash is walked.
  - pages of GET /v1/audit/org-reads and of .../checkpoints, any number, in
    any order: the root of every tree head the leaves reach from index 0 is
    recomputed and held to its signed root, and the report names the largest
    tree head that holds the leaves and the leaves after it that only the
    listing holds.
A tree head carries no key of its own, so --keys (GET /v1/verification-keys)
is required. The exit codes are the ones below.

Options:
  --trust-anchor              SPKI digest of a vault key you hold or took out
                              of band, as sha256:<64 hex>. Repeatable. The
                              installer prints the first key's digest, and the
                              Server's signing-key-digest.js derives one from
                              any key. The signed key statements are walked
                              from the pins, and an entry, checkpoint or
                              read-log row signed by a key they do not reach
                              fails (CHAIN_SIGNING_KEY_UNANCHORED and its
                              checkpoint and read-log counterparts). Applies
                              to a dump directory, an /audit-export file, an
                              export walk and the org-read log.
  --distrusted-key            A key the operator distrusts, as in the Server's
                              VAULT_DISTRUSTED_KEYS: sha256:<64 hex>,
                              optionally @<RFC 3339 instant>. Repeat it once
                              per key. What such a key stored from the
                              instant on (or, with none, from its retirement)
                              counts for nothing in the walk. Requires
                              --trust-anchor. A dated entry may name a pinned
                              key: the pin then vouches for what the key
                              stored before the instant. On a dump, entries
                              it signed before a trusted key retired it are
                              listed as accounted for and do not fail. Where
                              an export lists a key retired at the instant the
                              Server distrusts it from (distrustedFrom),
                              earlier than its signed retirement, a run without
                              the same entry fails on that window, and the
                              finding names the --distrusted-key to confirm
                              with the Server's operator.
  --report-format, -f         Output format. Default: text.
  --federation-key            <hubId>=<key>: a peer Server's federation key,
                              as its operator gives it: ML-DSA-87 or ES384 as
                              base64 SPKI DER, or the Ed25519 key of a Server
                              before 4.0.0 (base64 SPKI DER, or base64 of the
                              raw 32 bytes). Repeat it once per peer. A
                              receiving Server seals each peer message it
                              accepts on the chain entry it writes
                              (payload.wire), as the peer signed it. Every
                              sealed message is held to its body hash and to
                              its entry; one from a hub given here also has
                              its signature re-verified under that key, which
                              checks what the peer asserted from this Server's
                              export alone. A failure is
                              CHAIN_FEDERATION_WIRE_INVALID. Applies to a dump
                              directory, an /audit-export file and an export
                              walk. Name a hub twice to pin a second key no
                              succession links to the first: one listed
                              linked: false, or one its history does not list
                              at all.
  --federation-key-history    Path to a peer's key history, the JSON its
                              GET /.well-known/agledger-federation-keys.json
                              serves (no auth). Repeatable. Needs a
                              --federation-key for the same hub: every key the
                              history links to that key through successions
                              both keys signed is trusted inside its window,
                              so entries sealed before the peer changed its
                              federation key verify. Each message is placed
                              by its signed wire.timestamp, never by the
                              unsigned createdAt, with 300 seconds allowed
                              at each edge of the window. One signed under a
                              key earlier than that before the key's
                              activation fails, and so does one signed later
                              than that after its retirement unless
                              --allow-after-retirement is given.
  --allow-after-retirement    A sealed peer message signed under a key after
                              that key's retirement fails by default. This
                              flag accepts it and counts it as after
                              retirement, for a peer that kept signing
                              briefly after rotating because its process had
                              not restarted. Applies to a dump directory, an
                              /audit-export file and an export walk.
  --agent-keys                Path to a JSON file holding the public keys of
                              agent certs (ML-DSA-87, ML-DSA-65 or P-384;
                              Ed25519 for a cert issued before Server 4.0.0):
                              a JWK, a list of JWKs, or a {keys:[...]} JWK
                              Set. An entry may wrap its key as
                              {publicKeyJwk:{...}}. Each is the publicKeyJwk
                              an agent sent at cert exchange (also the cnf.jwk
                              claim in its certJws). An entry whose sealed
                              agent signature names one of them by thumbprint
                              has that signature re-verified offline, and
                              fails CHAIN_AGENT_SIGNATURE_INVALID if it does
                              not verify. Applies to a dump directory (added
                              to the cert keys the dump itself signs), an
                              /audit-export file and an export walk.
  --keys, -k                  Path to a JSON file holding supplied public
                              keys, for an /audit-export file, an export
                              walk or the org-read log. Accepts a
                              {keyId: SPKI-DER-base64} map, a
                              [{keyId, publicKey, ...}] list, or the raw
                              GET /v1/verification-keys response envelope
                              (the .data array is unwrapped automatically, and
                              the key statements it carries are walked with
                              the export's). Merged over any keys embedded in
                              the export.
  --require-key-id            Require every entry to reference this keyId.
                              Rejects otherwise-valid exports signed by a
                              retired or unexpected key.
  --expected-entry-count <n>  The number of entries the /audit-export must
                              hold, taken out of band (the record's entry
                              count from the Server or an earlier export).
                              The counts an export states about itself are
                              unsigned, so a chain cut from the end with
                              them deleted verifies; with this flag it fails
                              CHAIN_POSITION_GAP. /audit-export files and
                              schema-chain walks.
  --anchor-doc <file|dir>     An anchor document from the Server's anchor
                              bucket, or a directory of them, walked for
                              .json files (aws s3 cp --recursive of
                              s3://<bucket>/vault-anchors/ gives one).
                              Repeatable. The checkpoint each document signs
                              is compared with its chain when its signature
                              verifies under the artifact's keys, with its
                              signed iat inside the key's window (300 seconds
                              of skew at each edge). A document above the
                              last entry fails ANCHOR_CHAIN_CUT, one whose tip
                              is not the entry at its position fails
                              ANCHOR_CHAIN_REWRITTEN, and two documents at one
                              position over different tips fail ANCHOR_FORK,
                              unless a verified acknowledgement of lost
                              history (a RESTORE_EPOCH entry on the
                              platform-ops chain, signed after the anchor)
                              covers it. Every other document is listed as
                              not comparable with its reason and changes no
                              verdict; those of other chains are counted on
                              one line (--list-anchors lists each). Anchors
                              are judged through --as-of less one second,
                              else the artifact's own read time (an export's
                              anchorsJudgedThroughIat, a walk's latest page
                              read time), which is unsigned: an anchor above
                              the last entry held that is set aside on it, or
                              with no read time, reads VERIFIED, NOT ANCHORED
                              at best until --as-of is given. A walk judges a
                              chain it holds in part only at the positions it
                              holds (chain_held_in_part), reads
                              acknowledgements from the platform-ops chain
                              when it holds that chain whole, and holds a
                              document of a chain it holds no entry of to its
                              query: a bucket copy holds every org's chains,
                              so on an org admin's walk give that org's
                              --checkpoints listing, which names its chains.
                              A directory that holds no .json file is exit 2.
                              The bucket key a document was stored under is
                              read from its path, and the document must name
                              it. A plain sync copies the current version of
                              each key; fetch every object version to see a
                              fork.
                              A path that cannot be read, or a file that is
                              not JSON, is exit 2.
  --as-of <instant>           When you read the dump, the /audit-export, or
                              the last page of a walk, as RFC 3339. Anchors
                              and listed checkpoints signed after it are
                              listed and not judged; one signed before it
                              above a chain's last entry fails unless an
                              acknowledgement accounts for it. It takes
                              precedence over the read time the artifact
                              states about itself, which is unsigned; without
                              it, such an anchor holds the result at
                              VERIFIED, NOT ANCHORED (read_time_not_given). A
                              time earlier than the signed iat of an entry the
                              artifact holds is exit 2, naming the entry. On
                              an export walk, a page that states its own
                              exportMetadata.exportDate dates its batched
                              entries by it, and --as-of dates the pages
                              that state none (a Server before 4.0.0 serves
                              those). A batched entry with no
                              inclusion proof on such a page, written within
                              300 seconds before it, reads as waiting for its
                              batch head; with neither, every such entry
                              fails BATCH_UNATTESTED, and the report lists
                              them. A schema-chain page that states no read
                              time is dated by the pages' checkpoint blocks
                              when --as-of is not given.
  --acknowledgements <file|dir>
                              Acknowledgements of lost history the artifact
                              does not carry: a record export (its
                              checkpointEvidence.acknowledgedRewinds, for a
                              record the rewind covers), the pages of a bulk
                              export walk under a platform key (the
                              RESTORE_EPOCH entries of its platform-ops
                              chain), or a JSON array of acknowledgedRewinds
                              items; a directory is read for .json files.
                              Repeatable. Each is verified from its own
                              envelope, as an export's own are, and only its
                              signed coveredFindings are read, and each is
                              counted once beside those the artifact carries
                              (a bulk page from Server 4.0.0 carries the ones
                              naming its chains). A GET /v1/admin/vault/rewind
                              response carries no signed entry and is exit 2.
                              /audit-export files and export walks.
  --list-anchors              List every anchor document's line, those of
                              chains other than the artifact's included.
  --checkpoints <file>        A page of GET /v1/audit-vault/checkpoints, or a
                              JSON array of its pages. Repeatable. Export
                              walks only. Each signed checkpoint filed under a
                              chain the walk holds is verified (claim, key,
                              signature, key window) and held to the entry at
                              its position: a different payloadHash fails
                              CHECKPOINT_HASH_MISMATCH, and one signed before
                              the walk's read time above the last entry of a
                              chain the walk holds to its tip fails
                              CHECKPOINT_ROW_MISSING. One of a chain the walk
                              holds no entry of is held to the walk's query
                              (see the walk paragraph above). A
                              walk verifies each chain through the last
                              position it holds; a checkpoint of that position
                              holds the chain's end there, and a chain held
                              from position 1 to it is whole through it.
  --compliance-record <file>  A compliance record as GET /v1/records/{id}/
                              compliance-records/{complianceRecordId} serves
                              it, an array of them, or the list response.
                              Repeatable. Each is bound by its id to the
                              COMPLIANCE_ATTESTATION entry that names it: its
                              attestation must hash (SHA-256 over RFC 8785) to
                              the contentHash the entry signs
                              (CONTENT_HASH_MISMATCH), and its fields must be
                              the signed ones (CONTENT_FIELD_DRIFT). A record
                              of this record that no entry names fails
                              CONTENT_ROW_UNSIGNED. /audit-export files only.
  --proof <file>              An org-read inclusion proof, verified against
                              the tree head given as the target.
  --leaf <file>               The org-read leaf the --proof is walked from: a
                              row of GET /v1/audit/org-reads, a page of them,
                              or a dump's org_admin_reads row as JSON.
  --cosign-key <id>=<key>     A witness's public key for the witnessKeyId a
                              tree head carries, as base64 SPKI DER (Ed25519,
                              ECDSA P-256 or P-384, or ML-DSA). Repeatable.
                              The co-signature is verified over the tree
                              head's envelope bytes (the decoded
                              coseSign1Base64), read as hex or base64; ECDSA
                              as raw r||s or DER. One that does not verify
                              fails TENANT_CHECKPOINT_COSIGNATURE_INVALID.
  --require-cosignature       A tree head without a co-signature verified
                              under a --cosign-key fails
                              TENANT_CHECKPOINT_COSIGNATURE_INVALID.
  --require-supplied-keys     Refuse keys embedded in the export: an entry
                              whose only key is the export's own fails. This
                              says where a key came from, not that it is
                              trusted; pin --trust-anchor for that.
  --version, -V               Print this verifier's version and the
                              @agledger/verify-core it runs on.
  --help, -h                  Show this help.

Without --trust-anchor no key is anchored. Every key is taken from the
artifact itself (the dump's signing keys, the export's embedded keys, or
keys fetched from the same Server), and a key added to the Server alone
would verify. Such a run still finds tampering and still exits
0 when nothing fails, but it reports VERIFIED, NOT ANCHORED (JSON verdict
"unanchored"), never a trusted verdict. Ask the operator for the digest of a
vault key: the installer prints it, and signing-key-digest.js derives it.

The key-policy flags (--keys, --require-key-id, --require-supplied-keys)
apply to /audit-export files and export walks, and --keys to the org-read log
as well; a dump directory carries its own signed key history and rejects them.

A dump not scoped to one org carries the cert keys itself: each
EPHEMERAL_CERT_ISSUED entry on the platform-ops chain signs its cert's
publicKeyJwk, and a key is used once that chain has verified clean. An
org-scoped dump leaves the platform-ops chain out, and a per-record
/audit-export carries no cert keys, so for those pass --agent-keys. Where no
key is at hand the agent-signature check reports "not checked" and changes no
verdict.

A dump directory must contain:
  audit_vault.ndjson
  vault_checkpoints.ndjson
  vault_signing_keys.ndjson
  vault_key_statements.ndjson
  org_admin_reads.ndjson
  org_admin_reads_checkpoints.ndjson

A dump from a Server that signs entries in batches also carries, and the
verifier reads when present:
  vault_batch_heads.ndjson
  vault_batch_leaves.ndjson
An entry signed that way is verified through its leaf and the signed head the
leaf names. One written after the newest head has no leaf yet: it is reported
as not yet covered, and is not counted as verified.

A dump from a Server that has retired an Ed25519, ES256 or ES384 vault key
from a process that signs with ML-DSA also carries, and the verifier reads
when present:
  vault_history_seals.ndjson
  vault_history_seal_leaves.ndjson
With a --trust-anchor that reaches an ML-DSA key (pin the newest ML-DSA key,
and a key retired with force as well: a forced retirement voids every edge out
of its key), every entry and checkpoint such a key signed is held to the seal
an ML-DSA key signed at its retirement: at or below its chain's sealed tip,
and the sealed tip is the entry the chain holds. A key no seal covers leaves
its entries valid but unsealed, and the verdict reads VERIFIED, NOT ANCHORED.

audit_vault.ndjson is streamed, so vault size is bounded by disk, not memory.

Exit codes:
  0  verified, no failures (read the verdict: trusted with a --trust-anchor,
     unanchored without one)
  1  verification FAILED (the chain, log, or key statements do not hold up)
  2  no verdict (input missing, unreadable, or malformed, an export walk
     that holds no entries, or a Node.js older than 24.6.0, where nothing is
     checked)
  3  NOT ANCHORED: a --trust-anchor was given and nothing anchored to it
     (nothing fails without the pin, but the pin was not met: an artifact
     from another Server, or a forged one carrying its own keys, ends here),
     or the pin is an Ed25519, ES256 or ES384 key from before the Server moved
     to ML-DSA, and everything verifies once the ML-DSA key it handed over to
     is pinned as well (the findings that follow from the old pin are listed,
     and none is evidence of tampering: confirm the current pin with the
     operator and run again with it), or entries rest on an Ed25519, ES256 or
     ES384 key no history seal covers, or an export walk holds a chain only
     in part or a chain whose entries all still wait for their batch head
     (the report lists each such chain and why), or a result is held
     at not anchored for a reason it lists under "not anchored because" (a
     walk not read to its end, a chain set it cannot place, an anchor above
     the last entry held with no --as-of)
  4  COULD NOT VERIFY: the input was read, this host refused to compute
     some of its signatures, and it would be valid if the checks this host
     refused had verified; no entry was refuted (JSON verdict
     "unverifiable"). "Refused" is this verifier's own test of the host: an
     Ed25519 signature on a host whose OpenSSL FIPS provider is active, or an
     ML-DSA signature on a Node.js build without ML-DSA. Findings that follow
     from those checks (a closure or an entry the walk could not reach past
     them) are listed and marked so. Under a --trust-anchor this host
     computes, a key is trusted only through signatures this host computed,
     and only signatures over data are assumed. With no such pin (none, one
     that names no key in the input, or only one of an algorithm this host
     refused) the key statements this host could not check are assumed too,
     so a forgery reads the same: pin the Server's current key of an
     algorithm this host computes (confirm it with the operator), or run on
     a host whose runtime computes the algorithm.
     Either way the signatures this host refused were not verified, so this
     is not a verified result. Anything else failing is 1, and so is a
     check under a key of a type this verifier cannot compute, which the
     input alone asserts.

Codes 1, 2 and 4 mean different things. Treat only 1 as evidence of tampering.
`;

/**
 * List a report section's failures, noting how many were withheld. A systemic
 * problem on a large vault produces one failure per entry, so printing them all
 * buries the finding under megabytes of the same line.
 */
function failureLines(failures: readonly Failure[], failureCount: number, indent: string, mark: string | null = null): string[] {
  const lines = failures.map((f) => `${indent}[${f.code}] ${f.message}${mark !== null && f.code !== UNSUPPORTED ? ` (${mark})` : ''}`);
  const withheld = failureCount - failures.length;
  if (withheld > 0) {
    lines.push(`${indent}... and ${withheld} more not shown (${failureCount} total)`);
  }
  return lines;
}

/** What the text formatters need to know beyond the report itself. */
export interface TextReportOptions {
  /** The permit checks that failed, on a permit's export: the FAIL headline then says so. */
  permitFailedChecks?: readonly string[];
  /** Whether the caller passed `--agent-keys` (agent cert keys). Default false. */
  agentKeysSupplied?: boolean;
  /** Whether the caller passed `--federation-key` (peer federation keys). Default false. */
  federationKeysSupplied?: boolean;
  /** The count the caller passed with `--expected-entry-count`, if any. */
  expectedEntryCount?: number;
  /** `--list-anchors`: list every anchor document's line, those of other chains included. */
  listAnchors?: boolean;
}

/**
 * verify-core reads every entry of a chain, past a break, and runs the
 * optional checks on each entry that passed the rest; an entry that failed
 * another check is not counted. On a failed run the counters say so.
 */
const COUNTED_ON_SOUND_ENTRIES = ', counted on the entries that passed every other check';

/**
 * One line on the sealed federation messages. Each is held to its body hash
 * and to its entry, then checked under the peer key given for its hub, if
 * one was. `verified` passed under a key, `failed` failed a check (listed
 * below), and the rest came from a hub with no key, which is not a failure.
 */
/** The dump report's line for entries signed through batch heads. */
function batchedSummary(vault: { batchHeadCount: number; batchedEntries: number; pendingEntries: number }): string {
  const heads = `${vault.batchHeadCount} batch head${vault.batchHeadCount === 1 ? '' : 's'}`;
  const signed = `${vault.batchedEntries} entr${vault.batchedEntries === 1 ? 'y' : 'ies'} signed through ${heads}`;
  if (vault.pendingEntries === 0) return signed;
  return `${signed}; ${vault.pendingEntries} written after the newest head and NOT yet covered by one (not verified: take the dump again to get their leaves)`;
}

/** What would seal a key, when verify-core's detail does not already say it. */
function unsealedKeyLine(key: { keyId: string; detail: string }, indent: string, artifact: 'dump' | 'export'): string {
  const next = key.detail.includes('Retire it')
    ? ''
    : artifact === 'dump'
      ? ' If the Server wrote a seal at or after that retirement, take the dump again with vault_history_seals.ndjson and vault_history_seal_leaves.ndjson.'
      : ' If the Server wrote a seal at or after that retirement, take the export again from a Server that lists it in exportMetadata.historySeals.';
  // verify-core words its next step for an export; a dump is taken again the same way.
  const detail = artifact === 'dump' ? key.detail.replace('take the export again', 'take the dump again') : key.detail;
  return `${indent}unsealed key ${key.keyId}: ${detail}${next}`;
}

/**
 * The history-seal line: how the entries an Ed25519, ES256 or ES384 key signed
 * stand against the seals an ML-DSA key signed. `sealCount` is null on an
 * export, which does not count its seals apart from its proofs.
 */
function historySealSummary(
  counts: { sealed: number; unsealed: number; unsealedKeyCount: number; sealCount: number | null },
  check: CheckApplicability,
  keyTrust: KeyTrustReport,
  failed: boolean,
): string | null {
  const seals = counts.sealCount === null ? '' : ` seals=${counts.sealCount}`;
  if (check !== 'applied') {
    if (counts.sealCount === null || counts.sealCount === 0) return null;
    return keyTrust.status === 'no_anchor'
      ? `${seals.trim()} (not checked: no --trust-anchor was given; pin an ML-DSA vault key to hold entries to them)`
      : `${seals.trim()} (no entry was held to one: the --trust-anchor reaches no ML-DSA key, or no entry here is signed by a key a seal covers)`;
  }
  const base = `sealed=${counts.sealed} unsealed=${counts.unsealed}${seals}${failed ? COUNTED_ON_SOUND_ENTRIES : ''}`;
  const parts: string[] = [];
  if (counts.sealed > 0) {
    parts.push(`${counts.sealed} signed by an Ed25519, ES256 or ES384 key, each at or below its chain's tip in the history seal an ML-DSA key signed at that key's retirement`);
  }
  if (counts.unsealed > 0) {
    parts.push(`${counts.unsealed} signed by ${counts.unsealedKeyCount === 1 ? 'a key' : `${counts.unsealedKeyCount} keys`} no seal covers, each resting on its classical signature alone and NOT vouched for by an ML-DSA key: see below`);
  } else if (counts.unsealedKeyCount > 0) {
    parts.push(`a checkpoint is signed by ${counts.unsealedKeyCount === 1 ? 'a key' : `${counts.unsealedKeyCount} keys`} no seal covers: see below`);
  }
  if (parts.length === 0) return failed ? `${base} (none among them)` : base;
  return `${base} (${parts.join('; ')})`;
}

/** What an export's coverage line adds on a Server that signs in batches. */
function exportBatchedSuffix(coverage: { batched: number; pending: number }): string {
  if (coverage.batched === 0 && coverage.pending === 0) return '';
  const pending = coverage.pending === 0 ? '' : ` pending=${coverage.pending} (batched, NOT yet covered by a batch head: export again)`;
  return ` batched=${coverage.batched}${pending}`;
}

function federationWireSummary(
  counts: { present: number; verified: number; failed: number; afterRetirement: number },
  keysSupplied: boolean,
  failed = false,
): string {
  const retired = counts.afterRetirement > 0 ? ` after-retirement=${counts.afterRetirement}` : '';
  const base = `present=${counts.present} verified=${counts.verified} failed=${counts.failed}${retired}${failed ? COUNTED_ON_SOUND_ENTRIES : ''}`;
  if (counts.present === 0) return failed ? `${base} (none among them)` : `${base} (none on the chain)`;
  const noKey = counts.present - counts.verified - counts.failed;
  const retiredNote = `${counts.afterRetirement} signed by the peer under a key it had already retired: accepted because --allow-after-retirement was given`;
  if (noKey === 0 && counts.failed === 0) {
    const all = '(each hashed, matched to its entry, and signed by the peer key given for its hub';
    return counts.afterRetirement > 0 ? `${base} ${all}; ${retiredNote})` : `${base} ${all})`;
  }
  const parts: string[] = [];
  if (counts.failed > 0) parts.push(`${counts.failed} failed: see the failures below`);
  if (counts.afterRetirement > 0) parts.push(retiredNote);
  if (noKey > 0) {
    parts.push(
      keysSupplied
        ? `${noKey} hashed and matched to its entry, from a hub with no --federation-key, so the peer's signature was not checked`
        : `${noKey} hashed and matched to its entry; the peer signatures were NOT checked: pass --federation-key <hubId>=<key> for each peer`,
    );
  }
  return `${base} (${parts.join('; ')})`;
}

/**
 * One line on the evidence bodies an `?evidence=true` export inlines, worded
 * so an export taken without them never reads as evidence that was checked.
 */
function evidenceBindingSummary(
  counts: { present: number; verified: number; clientHashed: number; failed: number },
  failed = false,
): string {
  const hashed = counts.clientHashed > 0 ? ` client-hashed=${counts.clientHashed}` : '';
  const base = `present=${counts.present} verified=${counts.verified} failed=${counts.failed}${hashed}${failed ? COUNTED_ON_SOUND_ENTRIES : ''}`;
  if (counts.present === 0) {
    return failed ? `${base} (none among them)` : `${base} (none inlined: the export was taken without ?evidence=true, so it carries hashes only)`;
  }
  const parts: string[] = [];
  if (counts.verified > 0) parts.push(`${counts.verified} hashed (RFC 8785, SHA-256) to the evidenceHash or payloadHash its entry signs`);
  if (counts.clientHashed > 0) {
    parts.push(`${counts.clientHashed} on an encrypted-mode completion, whose signed hash covers a cleartext this export does not carry, so it was NOT re-bound`);
  }
  if (counts.failed > 0) parts.push(`${counts.failed} failed: see the failures below`);
  return `${base} (${parts.join('; ')})`;
}

/**
 * One line on the agent-signature check, worded by case so a PASS never reads
 * as covering signatures that were not re-verified. `present > verified` on a
 * passing report means some were not checked (no key for their cert, or a
 * caller-asserted identity), never that they failed; on a failing report the
 * failure is also listed. `keysFromChain` counts the cert keys a dump signs
 * itself (always 0 for an export).
 */
function agentSignatureSummary(
  counts: { present: number; verified: number },
  check: CheckApplicability,
  keysSupplied: boolean,
  keysFromChain = 0,
  failed = false,
): string {
  const base = `present=${counts.present} verified=${counts.verified}${failed ? COUNTED_ON_SOUND_ENTRIES : ''}`;
  if (counts.present === 0) return failed ? `${base} (none among them)` : `${base} (none on the chain)`;
  const unverified = counts.present - counts.verified;
  const onChain = `${keysFromChain} cert key${keysFromChain === 1 ? '' : 's'} the dump signs`;
  if (check === 'applied') {
    const against =
      keysFromChain === 0 ? 'the supplied keys' : keysSupplied ? `the supplied keys and the ${onChain}` : `the ${onChain}`;
    return unverified === 0
      ? `${base} (all re-verified against ${against})`
      : `${base} (${unverified} NOT verified: no key for their cert, a caller-asserted identity, or a failure listed in this report)`;
  }
  if (keysSupplied) {
    return `${base} (NOT verified: none of the supplied keys${keysFromChain === 0 ? '' : ` or the ${onChain}`} matches the cert thumbprint sealed with a Server-validated agent signature)`;
  }
  return keysFromChain === 0
    ? `${base} (NOT verified: pass --agent-keys with the agent cert keys to re-verify them)`
    : `${base} (NOT verified: none of the ${onChain} matches; pass --agent-keys with the agent cert keys to re-verify them)`;
}

/**
 * Whether a run failed only because its pin is a classical key from before the
 * Server moved to ML-DSA: verify-core read it `unanchored`, not valid, with
 * the keys the pin handed over to named. Its findings are consequences of the
 * pin, and the report lists them as such.
 */
function pinPredatesUpgrade(verdict: Verdict, keyTrust: KeyTrustReport, valid: boolean): boolean {
  return verdict === 'unanchored' && !valid && keyTrust.successorPins.length > 0;
}

/** What a stale-pin report says beside the findings that follow from the pin. */
const FROM_STALE_PIN = 'follows from the old pin, as the headline says; not evidence of tampering';

/** What an unverifiable report says beside the findings that follow from the checks this host refused. */
const FROM_REFUSED = 'follows from the checks this host could not compute, as the headline says; not evidence of tampering';

/** The same, where no pin this host computes was given and the key statements this host could not check were assumed. */
const ON_UNCHECKED_STATEMENTS = 'rests on key statements this host could not check, as the headline says';

const UNSUPPORTED = 'CHAIN_UNSUPPORTED_ALGORITHM';

/** The mark a report puts beside a finding that is not one on its own, or null. */
export function consequenceMark(verdict: Verdict, keyTrust: KeyTrustReport, valid: boolean, uncomputable: Uncomputable): string | null {
  if (pinPredatesUpgrade(verdict, keyTrust, valid)) return FROM_STALE_PIN;
  if (verdict !== 'unverifiable') return null;
  return uncomputable.assumed === 'data-and-key-statements' ? ON_UNCHECKED_STATEMENTS : FROM_REFUSED;
}

/** Prose wrapped to the report's width, each line indented. */
export function wrapped(text: string, indent: string, width = 96): string[] {
  const lines: string[] = [];
  let line = '';
  for (const word of text.split(/\s+/)) {
    if (line !== '' && indent.length + line.length + 1 + word.length > width) {
      lines.push(indent + line);
      line = word;
    } else {
      line = line === '' ? word : `${line} ${word}`;
    }
  }
  if (line !== '') lines.push(indent + line);
  return lines;
}

/** A list item wrapped with a hanging indent: continuation lines sit under its text. */
export function hanging(text: string, indent: string, width = 96): string[] {
  const [first = '', ...rest] = wrapped(text, indent, width);
  return rest.length === 0 ? [first] : [first, ...wrapped(rest.map((l) => l.trim()).join(' '), `${indent}  `, width)];
}

/**
 * The headline. `unanchored` gets its own words so that a run which found
 * nothing wrong but anchored nothing can never be read, or grepped, as a
 * trusted PASS.
 */
export function headline(verdict: Verdict, kind: string, keyTrust: KeyTrustReport, valid: boolean, uncomputable: Uncomputable, unsealedKeyCount = 0, capped: readonly VerdictCap[] = []): string[] {
  if (verdict === 'trusted') {
    return [
      `[PASS] AGLedger offline verification (${kind})`,
      '  Nothing failed, and every Server signature was checked under a key the signed key statements',
      '  link to a --trust-anchor you gave.',
    ];
  }
  if (verdict === 'failed') {
    const note = uncomputableNote(uncomputable);
    return [
      `[FAIL] AGLedger offline verification (${kind})`,
      '  Verification FAILED: the chain, the read log or the key statements do not hold up.',
      '  Each finding is listed below, and "broken at" names the first that is not a check this',
      '  host could not compute.',
      ...(note === '' ? [] : wrapped(note, '  ')),
    ];
  }
  if (verdict === 'unverifiable') {
    return [
      `[COULD NOT VERIFY] AGLedger offline verification (${kind})`,
      ...wrapped(`${unverifiableDetail(uncomputable)} Each failure is listed below; the could-not-compute ones read CHAIN_UNSUPPORTED_ALGORITHM, and any other is marked as ${uncomputable.assumed === 'data-and-key-statements' ? 'resting on key statements this host could not check' : 'following from them'}.`, '  '),
    ];
  }
  if (pinPredatesUpgrade(verdict, keyTrust, valid)) {
    return [
      `[NOT ANCHORED] AGLedger offline verification (${kind})`,
      ...wrapped(`${pinPredatesDetail(keyTrust.successorPins)} The findings below follow from the old pin alone and are listed as such.`, '  '),
    ];
  }
  if (!valid) {
    return [
      `[NOT ANCHORED] AGLedger offline verification (${kind})`,
      '  The --trust-anchor you gave reaches none of the signing keys here, so every signed entry',
      '  reads as unanchored. Without the pin, nothing fails: this is the result for an artifact',
      '  from another Server than the one pinned, and equally for one re-signed wholesale under',
      '  keys of its own. NOT a trusted verdict. Check that the pin is this Server\'s vault key.',
    ];
  }
  if (capped.length > 0 && keyTrust.status === 'walked') {
    return [
      `[VERIFIED, NOT ANCHORED] AGLedger offline verification (${kind})`,
      ...wrapped(`Nothing failed, and every signature checked here verified under a key the --trust-anchor reaches, but this is NOT a trusted verdict: ${capSummary(capped)} Each is listed under "not anchored because" below.`, '  '),
    ];
  }
  if (unsealedKeyCount > 0) {
    return [
      `[VERIFIED, NOT ANCHORED] AGLedger offline verification (${kind})`,
      '  Nothing failed, but this is NOT a trusted verdict: the --trust-anchor reaches an ML-DSA key,',
      `  and rows here are signed by ${unsealedKeyCount === 1 ? 'an Ed25519, ES256 or ES384 key' : `${unsealedKeyCount} Ed25519, ES256 or ES384 keys`} that no history seal`,
      '  covers, so they rest on their classical signatures alone. Each such key is listed under',
      '  "history seal" below, with what seals it.',
    ];
  }
  if (keyTrust.status === 'no_anchored_signature') {
    return [
      `[VERIFIED, NOT ANCHORED] AGLedger offline verification (${kind})`,
      '  Nothing failed, but this is NOT a trusted verdict: the --trust-anchor was walked, but no',
      '  signature here verified under a key it anchors. An entry written before the install',
      '  began signing carries no signature, and says nothing about who wrote it.',
    ];
  }
  return [
    `[VERIFIED, NOT ANCHORED] AGLedger offline verification (${kind})`,
    '  Nothing failed, but this is NOT a trusted verdict: no --trust-anchor was given, so every',
    '  signing key was taken on the word of the artifact itself, and a key written into the',
    '  Server\'s database alone would verify. Ask the operator for the SPKI digest of a vault',
    '  key (the installer prints it; signing-key-digest.js derives it from any key) and',
    '  re-run with --trust-anchor sha256:<hex>.',
  ];
}

/** One sentence naming what holds a result at not anchored. */
export function capSummary(capped: readonly VerdictCap[]): string {
  const by = new Set(capped.map((c) => c.reason));
  const parts = [
    by.has('walk_not_read_to_end') ? 'the walk does not end at a null nextCursor, or shows a page missing' : null,
    by.has('chain_set_undecided') ? 'a checkpoint names a chain the walk holds no entry of, and the walk cannot place it inside or outside its query' : null,
    by.has('read_time_not_given') ? 'an anchor or listed checkpoint signs a position above the last entry held, and only the time you read the artifact (--as-of) tells entries written since from a cut' : null,
  ].filter((x) => x !== null);
  return `${parts.join('; and ')}.`;
}

/** The "not anchored because" lines of a report: each cap's sentence. Callers pass none unless the verdict is unanchored. */
export function capLines(capped: readonly VerdictCap[], indent = '  '): string[] {
  if (capped.length === 0) return [];
  const shown = capped.slice(0, 20);
  return [
    `${indent}not anchored because: ${capped.length === 1 ? '1 reason holds' : `${capped.length} reasons hold`} this result at VERIFIED, NOT ANCHORED`,
    ...shown.flatMap((c) => hanging(`- [${c.reason}] ${flagWording(c.detail)}`, `${indent}  `)),
    ...(capped.length > shown.length ? [`${indent}  ... and ${capped.length - shown.length} more not shown (--report-format json lists every one)`] : []),
  ];
}

/** The key-anchoring section, shared by the dump and export reports. */
export function keyTrustLines(keyTrust: KeyTrustReport, indent: string, mark: string | null = null): string[] {
  if (keyTrust.status === 'no_anchor') {
    return [`${indent}status      : NOT RUN (no --trust-anchor given; no key is anchored)`];
  }
  const ids = (list: readonly string[]) => (list.length === 0 ? '(none)' : list.join(', '));
  const unsignedOnly = keyTrust.status === 'no_anchored_signature' ? '; NO signature verified under an anchored key' : '';
  const lines = [
    `${indent}status      : walked from ${keyTrust.anchors.join(', ')} (${keyTrust.order === 'written' ? 'write order' : 'signed order'})${unsignedOnly}`,
    `${indent}anchored    : ${ids(keyTrust.anchoredKeyIds)}`,
    `${indent}unanchored  : ${ids(keyTrust.unanchoredKeyIds)}`,
  ];
  if (keyTrust.undecidedKeyIds.length > 0) {
    lines.push(`${indent}undecided   : ${ids(keyTrust.undecidedKeyIds)} (reached only through a signature this host cannot compute)`);
  }
  if (keyTrust.successorPins.length > 0) {
    lines.push(`${indent}handed to   : ${keyTrust.successorPins.join(', ')} (ML-DSA, from a pinned key; a classical pin does not reach it)`);
  }
  lines.push(`${indent}findings    : ${keyTrust.findings.length}${mark !== null && keyTrust.findings.length > 0 ? ` (each ${mark})` : ''}`);
  for (const f of keyTrust.findings) {
    lines.push(`${indent}  [${f.code}] ${f.keyId === null ? '' : `key ${f.keyId}: `}${f.detail}`);
  }
  for (const n of keyTrust.notes) {
    lines.push(`${indent}  note: ${n.keyId === null ? '' : `key ${n.keyId}: `}${confirmBeforePinning(n.detail)}`);
  }
  for (const n of keyTrust.accounted) {
    lines.push(`${indent}  accounted for: ${n.keyId === null ? '' : `key ${n.keyId}: `}${n.detail}`);
  }
  return lines;
}

/**
 * A note that tells the reader to pin a key names a key the artifact itself
 * carries, and an artifact re-signed under someone else's keys names theirs.
 * The report adds that the key is confirmed with the operator first.
 */
function confirmBeforePinning(detail: string): string {
  return /\bPin sha256:[0-9a-f]{64}\b/.test(detail)
    ? `${detail} That key is named by the artifact: confirm it is the Server's pin with its operator before pinning it.`
    : detail;
}

function accountedChainName(a: AccountedEntry): string {
  if (a.chain === 'record') return `Record ${a.recordId}`;
  if (a.chain === 'admin') return 'Chain admin';
  return `Chain schema:${a.orgId ?? '__platform__'}`;
}

export function formatDumpReportText(report: VerifyReport, options: TextReportOptions = {}): string {
  const lines: string[] = [];
  lines.push(...headline(report.verdict, 'dump', report.keyTrust, report.ok, report.uncomputable, report.vault.unsealedKeys.length, report.capped));
  lines.push(...capLines(report.verdict === 'unanchored' ? report.capped : []));
  const stale = pinPredatesUpgrade(report.verdict, report.keyTrust, report.ok);
  const mark = consequenceMark(report.verdict, report.keyTrust, report.ok, report.uncomputable);
  const fromStalePin = (count: number) => (stale && count > 0 ? ` (each ${FROM_STALE_PIN})` : '');
  const listMark = stale ? null : mark;
  if (report.brokenAt !== null) {
    const b = report.brokenAt;
    const where = [b.scopeId, b.position === undefined ? undefined : `pos ${b.position}`, b.leafIndex === undefined ? undefined : `leaf ${b.leafIndex}`].filter((x) => x !== undefined).join(' ');
    lines.push(`  broken at: [${b.code}] ${where === '' || b.message.includes(`${where}: `) ? '' : `${where}: `}${b.message}${mark !== null && b.code !== UNSUPPORTED ? ` (${mark})` : ''}`);
  }
  lines.push('');
  lines.push('key anchoring');
  lines.push(...keyTrustLines(report.keyTrust, '  ', mark));
  lines.push('');
  lines.push('audit_vault chain');
  lines.push(`  records     : ${report.vault.recordCount}`);
  lines.push(`  entries     : ${report.vault.entryCount}`);
  lines.push(`  checkpoints : ${report.vault.checkpointCount}`);
  lines.push(`  checkpointed: ${checkpointedChainsSummary(report.vault.checkpointedChainCount, report.vault.recordCount)}`);
  lines.push(
    `  agent sigs  : ${agentSignatureSummary(report.vault.agentSignatures, report.vault.optionalChecks.agent_signature, options.agentKeysSupplied ?? false, report.vault.certKeysFromChain, report.vault.failureCount > 0)}`,
  );
  lines.push(
    `  peer msgs   : ${federationWireSummary(report.vault.federationWire, options.federationKeysSupplied ?? false, report.vault.failureCount > 0)}`,
  );
  if (report.vault.batchHeadCount > 0 || report.vault.batchedEntries > 0 || report.vault.pendingEntries > 0) {
    lines.push(`  batched     : ${batchedSummary(report.vault)}`);
  }
  const sealLine = historySealSummary(
    { sealed: report.vault.sealedEntries, unsealed: report.vault.unsealedEntries, unsealedKeyCount: report.vault.unsealedKeys.length, sealCount: report.vault.historySealCount },
    report.vault.optionalChecks.history_seal,
    report.keyTrust,
    report.vault.failureCount > 0,
  );
  if (sealLine !== null) lines.push(`  history seal: ${sealLine}`);
  lines.push(...report.vault.unsealedKeys.map((k) => unsealedKeyLine(k, '    ', 'dump')));
  lines.push(`  failures    : ${report.vault.failureCount}${fromStalePin(report.vault.failureCount)}`);
  lines.push(...failureLines(report.vault.failures, report.vault.failureCount, '    ', listMark));
  if (report.vault.accountedCount > 0) {
    // Signed by a key the operator distrusts, before a key the walk trusts
    // retired it: the distrust entry accounts for them. Not verified and not
    // failures, and listed so nobody reads them as vouched for.
    lines.push(`  accounted for: ${report.vault.accountedCount} (signed by a distrusted key before its retirement; not verified)`);
    lines.push(...report.vault.accounted.map((a) => `    [${a.code}] ${accountedChainName(a)} pos ${a.position} key ${a.keyId}: ${a.detail}`));
    const withheld = report.vault.accountedCount - report.vault.accounted.length;
    if (withheld > 0) lines.push(`    ... and ${withheld} more not shown (${report.vault.accountedCount} total)`);
  }
  if (report.vault.accountedCheckpointCount > 0) {
    // Set aside the same way, and never evidence: no chain was compared with
    // one of these.
    lines.push(`  checkpoints set aside: ${report.vault.accountedCheckpointCount} (signed by a distrusted key before its retirement; not verified, and no chain was judged against them)`);
    lines.push(...report.vault.accountedCheckpoints.map((a) => `    [${a.code}] ${accountedChainName(a)} checkpoint pos ${a.position} key ${a.keyId}: ${a.detail}`));
    const withheld = report.vault.accountedCheckpointCount - report.vault.accountedCheckpoints.length;
    if (withheld > 0) lines.push(`    ... and ${withheld} more not shown (${report.vault.accountedCheckpointCount} total)`);
  }
  lines.push(...dumpAnchorLines(report.vault.anchors, options.listAnchors ?? false));
  lines.push('');
  lines.push('org_admin_reads chain');
  lines.push(`  orgs             : ${report.orgAdminReads.orgCount}`);
  lines.push(`  leaves           : ${report.orgAdminReads.leafCount}`);
  lines.push(`  checkpoints      : ${report.orgAdminReads.checkpointCount}`);
  lines.push(`  witness cosigned : ${report.orgAdminReads.witnessCosignedCheckpoints.length}`);
  for (const w of report.orgAdminReads.witnessCosignedCheckpoints) {
    lines.push(`    checkpoint=${w.checkpointId} witnessKeyId=${w.witnessKeyId} (signature recorded, not verified)`);
  }
  lines.push(`  failures         : ${report.orgAdminReads.failureCount}${fromStalePin(report.orgAdminReads.failureCount)}`);
  lines.push(
    ...failureLines(report.orgAdminReads.failures, report.orgAdminReads.failureCount, '    ', listMark),
  );
  if (report.orgAdminReads.accountedCount > 0) {
    lines.push(`  accounted for    : ${report.orgAdminReads.accountedCount} (signed by a distrusted key before its retirement; not verified, and no root was compared for a tree head)`);
    lines.push(...report.orgAdminReads.accounted.map((a) => `    [${a.code}] Org ${a.orgId} ${a.kind === 'leaf' ? `leaf ${a.at}` : `tree head at size ${a.at}`} key ${a.keyId}: ${a.detail}`));
    const withheld = report.orgAdminReads.accountedCount - report.orgAdminReads.accounted.length;
    if (withheld > 0) lines.push(`    ... and ${withheld} more not shown (${report.orgAdminReads.accountedCount} total)`);
  }
  return lines.join('\n');
}

export function formatExportReportText(
  result: VerifyExportResult,
  options: TextReportOptions = {},
): string {
  const lines: string[] = [];
  lines.push(...headline(result.verdict, 'audit-export', result.keyTrust, result.valid, result.uncomputable, result.historySeal.unsealedKeys.length, result.capped));
  if (result.verdict === 'failed' && (options.permitFailedChecks?.length ?? 0) > 0) {
    lines.push(...wrapped(permitFailureLine(options.permitFailedChecks ?? []), '  '));
  }
  lines.push('');
  lines.push(`  record            : ${result.recordId}`);
  lines.push(`  entries           : ${result.verifiedEntries}/${result.totalEntries} verified`);
  lines.push(`  entry count       : ${entryCountSummary(result.entryCount, result.totalEntries, options.expectedEntryCount, result.checkpointEvidence)}`);
  lines.push(`  checkpoint        : ${checkpointSummary(result.checkpointEvidence)}`);
  lines.push(`  receipts          : ${receiptsSummary(result.receipts)}`);
  lines.push(...exportEvidenceLines(result, options.listAnchors ?? false));
  lines.push(...capLines(result.verdict === 'unanchored' ? result.capped : []));
  lines.push(
    `  signature coverage: signed=${result.signatureCoverage.signed} unsigned=${result.signatureCoverage.unsigned} skipped=${result.signatureCoverage.skipped}${exportBatchedSuffix(result.signatureCoverage)}`,
  );
  lines.push(
    `  key provenance    : supplied=${result.keyProvenance.supplied} embedded=${result.keyProvenance.embedded}`,
  );
  // Where a key came from is not whether it is trusted: a full re-sign with a
  // swapped key passes against the export's own keys and against keys fetched
  // from the same Server alike. Only the walk from a pin says a key is trusted,
  // so that is what the report states beside the provenance counters.
  lines.push('  key anchoring');
  const mark = consequenceMark(result.verdict, result.keyTrust, result.valid, result.uncomputable);
  lines.push(...keyTrustLines(result.keyTrust, '    ', mark));
  lines.push(
    `  agent signatures  : ${agentSignatureSummary(result.agentSignatures, result.optionalChecks.agent_signature, options.agentKeysSupplied ?? false, 0, !result.valid)}`,
  );
  lines.push(
    `  peer messages     : ${federationWireSummary(result.federationWire, options.federationKeysSupplied ?? false, !result.valid)}`,
  );
  lines.push(`  evidence bodies   : ${evidenceBindingSummary(result.evidenceBinding, !result.valid)}`);
  const sealLine = historySealSummary(
    { ...result.historySeal, unsealedKeyCount: result.historySeal.unsealedKeys.length, sealCount: null },
    result.optionalChecks.history_seal,
    result.keyTrust,
    !result.valid,
  );
  if (sealLine !== null) lines.push(`  history seal      : ${sealLine}`);
  lines.push(...result.historySeal.unsealedKeys.map((k) => unsealedKeyLine(k, '    ', 'export')));
  if (result.brokenAt) {
    lines.push(`  broken at pos ${result.brokenAt.position}: [${result.brokenAt.code}] ${result.brokenAt.detail ?? ''}${mark !== null && result.brokenAt.code !== UNSUPPORTED ? ` (${mark})` : ''}`);
  }
  // A PASS must not be read as vouching for unsigned display projections
  // (e.g. actorDisplayName). The attribution the export's guide points at
  // instead, actorOwnerId/actorId, IS signature-covered, so say whether this
  // run actually checked it rather than leaving the reader to assume.
  // An export taken with ?evidence=true lists `evidence` among its unsigned
  // fields. It is no display projection: each body is held to the hash its
  // entry signs, and the evidence-bodies line above carries that result.
  const projections = result.unsignedProjectionFields.filter((f) => f !== 'evidence');
  if (projections.length > 0) {
    // `applied` says the check RAN, not that it passed, so a failed run must
    // not be told its attribution agrees: on a FAIL the verdict above is the
    // only thing this note may defer to.
    const attribution =
      result.optionalChecks.actor_attribution !== 'applied'
        ? 'Attribution (actorId/actorOwnerId) carries no signed actor claim in this export, so it was NOT cross-checked.'
        : result.valid
          ? 'Attribution (actorId/actorOwnerId/actorRole) was cross-checked against the signed actor claim and agrees.'
          : 'Attribution (actorId/actorOwnerId/actorRole) is cross-checked against the signed actor claim, and this run did not verify, so nothing above is vouched for.';
    lines.push(
      `  note              : ${projections.length} unsigned display projection field(s) (${projections.join(', ')}) are NOT signature-covered. ${attribution}`,
    );
  }
  if (projections.length < result.unsignedProjectionFields.length) {
    lines.push(
      '  note              : inlined evidence bodies sit outside the signature and count only as far as each was held to the hash its entry signs; see "evidence bodies" above.',
    );
  }
  return lines.join('\n');
}

/**
 * What the export's entry count was held to. A chain cut from the end still
 * verifies entry by entry, so the reader is told which stated count, if any,
 * stood behind the number above.
 */
function entryCountSummary(count: VerifyExportResult['entryCount'], held: number, supplied: number | undefined, checkpoint: VerifyExportResult['checkpointEvidence']): string {
  if (supplied !== undefined) {
    return held === supplied
      ? `held to the ${supplied} given with --expected-entry-count`
      : `${held} where --expected-entry-count gives ${supplied}`;
  }
  // Only a signed checkpoint holds a count; the export's own expectedEntries is unsigned.
  if (checkpoint.state === 'verified' && checkpoint.position !== null) {
    return held < checkpoint.position
      ? `${held} where the signed checkpoint at position ${checkpoint.position} anchors ${checkpoint.position}`
      : `at least ${checkpoint.position}, held by the signed checkpoint at position ${checkpoint.position}; ${held - checkpoint.position} here newer than it. A checkpoint is a floor: entries written after the last one here are not ruled out`;
  }
  if (count.expectedEntries !== null) {
    const unheld = checkpoint.state === 'failed' ? `the checkpoint here at position ${checkpoint.position ?? '?'} failed` : 'no signed checkpoint here holds the count';
    return held < count.expectedEntries
      ? `${held} where the export states expectedEntries ${count.expectedEntries}, unsigned: ${unheld}`
      : `${held}; the export states expectedEntries ${count.expectedEntries}, unsigned: ${unheld}, so a chain cut from the end with it edited would pass. Hold it to a count you took out of band with --expected-entry-count`;
  }
  if (count.statedEntries !== null) {
    return held < count.statedEntries
      ? `${held} where the export states ${count.statedEntries}; it names no checkpoint for this record yet`
      : `${held}, as the export states, unsigned; it names no checkpoint for this record yet, so a chain cut from the end with the count edited would pass. Hold it to a count you took out of band with --expected-entry-count`;
  }
  return 'the file\'s own; the export states no count and names no checkpoint, so a chain cut from the end would pass. Hold it to a count you took out of band with --expected-entry-count';
}

/** What the checkpoint the export embeds showed. */
function checkpointSummary(cp: VerifyExportResult['checkpointEvidence']): string {
  switch (cp.state) {
    case 'absent':
      return 'none embedded, so nothing signed holds the chain\'s length';
    case 'verified':
      return `signed checkpoint at position ${cp.position} verified; the chain is held to it`;
    case 'unsigned':
      return `unsigned checkpoint at position ${cp.position}, written before the install began signing`;
    case 'accounted':
      return `checkpoint at position ${cp.position} is signed by a key distrustedKeys sets aside; not evidence`;
    case 'failed':
      return `checkpoint at position ${cp.position} failed; see broken at`;
  }
}

/** Receipts on a ?receipts=true export. */
function receiptsSummary(r: VerifyExportResult['receipts']): string {
  return r.present === 0 ? 'none (an export taken with ?receipts=true carries them)' : `${r.verified}/${r.present} verified`;
}

/** How many chains a checkpoint holds the length of, and what the rest rest on. */
function checkpointedChainsSummary(checkpointed: number, chains: number): string {
  const rest = chains - checkpointed;
  if (chains === 0) return '0 of 0 chains';
  if (rest <= 0) return `${checkpointed} of ${chains} chains, each held to a checkpoint`;
  return `${checkpointed} of ${chains} chains held to a checkpoint; the length of the other ${rest} is the dump's own`;
}

export interface CliResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

function isDirectory(target: string): boolean {
  try {
    return statSync(target).isDirectory();
  } catch {
    return false;
  }
}

function looksLikeAuditExport(value: unknown): value is RecordAuditExportInput {
  return (
    typeof value === 'object' &&
    value !== null &&
    'exportMetadata' in value &&
    'entries' in value
  );
}

/**
 * Report "no verdict was reached" in whichever format the caller asked for.
 * Under `--report-format json` the message still has to arrive as JSON: a
 * machine consumer that gets a bare line of prose cannot tell an unreadable
 * dump from a broken chain, which is the distinction exit code 2 exists to draw.
 */
export function cannotVerify(
  message: string,
  format: ParsedArgs['reportFormat'],
  error: Omit<CannotVerifyReport['error'], 'message'> = { kind: 'input' },
): CliResult {
  if (format === 'json') {
    const body: CannotVerifyReport = { ok: false, error: { ...error, message } };
    return { exitCode: EXIT_CANNOT_VERIFY, stdout: JSON.stringify(body, null, 2) + '\n', stderr: '' };
  }
  return { exitCode: EXIT_CANNOT_VERIFY, stdout: '', stderr: `${message}\n` };
}

/** A pin parser's message, named by the flag that carried the value. */
function flagMessage(message: string): string {
  return message
    .replaceAll(/\bfederationKeys\[\d+\]\.history\b/g, '--federation-key-history')
    .replaceAll(/\bfederationKeys\[\d+\]/g, '--federation-key')
    .replace(/^trustAnchors entry /, '--trust-anchor ')
    .replace(/^distrustedKeys entry /, '--distrusted-key ')
    .replace(/^distrustedKeys names /, '--distrusted-key names ')
    .replace(/^(sha256:[0-9a-f]{64}) is a trust anchor and a distrusted key with no instant,/, '$1 is a --trust-anchor and a --distrusted-key with no instant,');
}

/**
 * verify-core words a finding, note or failure for a library caller, so its
 * advice names options (`give distrustedKeys sha256:<hex>@<instant>`,
 * `pin sha256:<hex> in trustAnchors`). A CLI user gives those as flags, so the report
 * names the flag; the library's own result objects are left as they are.
 */
const OPTION_FLAGS: ReadonlyArray<readonly [RegExp, string]> = [
  [/\badd (sha256:[0-9a-f]{64}) to distrustedKeys\b/g, 'add --distrusted-key $1'],
  [/\bis in distrustedKeys\b/g, 'is given as a --distrusted-key'],
  [/\bin trustAnchors\b/g, 'with --trust-anchor'],
  [/\bNo trustAnchors were given\b/g, 'No --trust-anchor was given'],
  [/\bdistrustedKeys\b/g, '--distrusted-key'],
  [/\btrustAnchors\b/g, '--trust-anchor'],
  [/\brequireSuppliedKeys\b/g, '--require-supplied-keys'],
  [/\brequireKeyId\b/g, '--require-key-id'],
  [/\bagentKeys\b/g, '--agent-keys'],
  [/\bfederationKeys\b/g, '--federation-key'],
  [/\ballowAfterRetirement\b/g, '--allow-after-retirement'],
  [/\bexpectedEntryCount\b/g, '--expected-entry-count'],
  [/\banchorDocuments\b/g, '--anchor-doc'],
  [/\bas exportDate\b/g, 'with --as-of'],
  [/(?<![.\w])exportDate\b/g, '--as-of'],
  [/(?<![.\w])asOf\b/g, '--as-of'],
  [/\(acknowledgements\)/g, '(--acknowledgements)'],
  [/\bcomplianceRecords\b/g, '--compliance-record'],
];

/** One prose string from a report, its option names given as this CLI's flags. */
export function flagWording(text: string): string {
  return OPTION_FLAGS.reduce((s, [pattern, flag]) => s.replace(pattern, flag), text);
}

/**
 * The prose a key-trust report carries, worded by {@link flagWording}: its
 * detail and each finding, note and accounted-for detail. Ids, digests and
 * instants are data and pass through as they are.
 */
export function keyTrustWithFlags(keyTrust: KeyTrustReport): KeyTrustReport {
  const prose = <T extends { detail: string }>(item: T): T => ({ ...item, detail: flagWording(item.detail) });
  return {
    ...keyTrust,
    detail: flagWording(keyTrust.detail),
    findings: keyTrust.findings.map(prose),
    notes: keyTrust.notes.map(prose),
    accounted: keyTrust.accounted.map(prose),
  };
}

/** An export result with its prose (the details verify-core writes) worded by {@link flagWording}. */
export function exportResultWithFlags(result: VerifyExportResult): VerifyExportResult {
  const detail = <T extends { detail?: string }>(item: T): T =>
    item.detail === undefined ? item : { ...item, detail: flagWording(item.detail) };
  return {
    ...result,
    ...(result.brokenAt ? { brokenAt: detail(result.brokenAt) } : {}),
    entries: result.entries.map(detail),
    keyTrust: keyTrustWithFlags(result.keyTrust),
    capped: result.capped.map(detail),
    anchors: { ...result.anchors, verdicts: result.anchors.verdicts.map(detail), findings: result.anchors.findings.map(detail) },
    acknowledgedRewinds: { ...result.acknowledgedRewinds, items: result.acknowledgedRewinds.items.map(detail) },
    suppliedAcknowledgements: { ...result.suppliedAcknowledgements, items: result.suppliedAcknowledgements.items.map(detail) },
  };
}

/** A dump report with its prose (failure messages and details) worded by {@link flagWording}. */
export function dumpReportWithFlags(report: VerifyReport): VerifyReport {
  const failure = (f: Failure): Failure => ({ ...f, message: flagWording(f.message) });
  return {
    ...report,
    keyTrust: keyTrustWithFlags(report.keyTrust),
    capped: report.capped.map((c) => ({ ...c, detail: flagWording(c.detail) })),
    vault: {
      ...report.vault,
      anchors: report.vault.anchors === null ? null : {
        ...report.vault.anchors,
        verdicts: report.vault.anchors.verdicts.map((v) => ({ ...v, detail: flagWording(v.detail) })),
        capped: report.vault.anchors.capped.map(flagWording),
      },
      failures: report.vault.failures.map(failure),
      accounted: report.vault.accounted.map((a) => ({ ...a, detail: flagWording(a.detail) })),
      accountedCheckpoints: report.vault.accountedCheckpoints.map((a) => ({ ...a, detail: flagWording(a.detail) })),
      unsealedKeys: report.vault.unsealedKeys.map((k) => ({ ...k, detail: flagWording(k.detail) })),
    },
    orgAdminReads: {
      ...report.orgAdminReads,
      failures: report.orgAdminReads.failures.map(failure),
      accounted: report.orgAdminReads.accounted.map((a) => ({ ...a, detail: flagWording(a.detail) })),
    },
  };
}

const FEDERATION_KEY_SHAPE =
  'Each --federation-key is <hubId>=<key>: the peer\'s hub id, then its federation key as its operator gives it: ML-DSA-87 or ES384 as base64 SPKI DER, or the Ed25519 key of a Server before 4.0.0 as base64 SPKI DER or base64 of the raw 32 bytes.';

/**
 * `--federation-key` values into the `[{ hubId, publicKey }]` list verify-core
 * takes, or the usage-error message. Each value is checked here, before any
 * verification runs, so a bad key is reported as a bad key rather than as a
 * verdict. A hub named twice pins two keys.
 */
export function parseFederationKeys(values: readonly string[]): FederationKeyEntry[] | string {
  const out: FederationKeyEntry[] = [];
  for (const value of values) {
    const at = value.indexOf('=');
    const hubId = at === -1 ? '' : value.slice(0, at).trim();
    const key = at === -1 ? '' : value.slice(at + 1).trim();
    if (hubId === '' || key === '') return `Invalid --federation-key ${JSON.stringify(value)}: ${FEDERATION_KEY_SHAPE}`;
    if (normalizeFederationKey(key) === null) {
      return `Invalid --federation-key for hub ${hubId}: the key is not a federation public key. ${FEDERATION_KEY_SHAPE}`;
    }
    out.push({ hubId, publicKey: key });
  }
  return out;
}

/**
 * Attach each `--federation-key-history` file to the `--federation-key` entry
 * for its hub (the document names its hub), or the usage-error message. A
 * history needs a key for its hub, since the history alone is the peer's word.
 */
export function attachFederationKeyHistories(keys: FederationKeyEntry[], paths: readonly string[]): FederationKeyEntry[] | string {
  const out = keys.map((k) => ({ ...k }));
  for (const path of paths) {
    let doc: unknown;
    try {
      doc = JSON.parse(readFileSync(path, 'utf-8'));
    } catch (err) {
      return `Cannot read --federation-key-history ${path}: ${(err as Error).message}`;
    }
    const hubId = doc !== null && typeof doc === 'object' ? (doc as { hubId?: unknown }).hubId : undefined;
    if (typeof hubId !== 'string' || hubId === '') {
      return `--federation-key-history ${path} is not a key-history document naming its hub (GET /.well-known/agledger-federation-keys.json on the peer, with federation configured).`;
    }
    const entry = out.find((k) => k.hubId === hubId && k.history === undefined) ?? out.find((k) => k.hubId === hubId);
    if (entry === undefined) {
      return `--federation-key-history ${path} is hub ${hubId}'s, and no --federation-key names that hub. Give the key you hold for it (the signingPublicKey your peer row holds, or one its operator confirmed): the history is trusted only from a key you pinned.`;
    }
    if (entry.history !== undefined) out.push({ hubId, publicKey: entry.publicKey, history: doc as FederationKeyHistoryDocument });
    else entry.history = doc as FederationKeyHistoryDocument;
  }
  return out;
}

/** The `version` in a package.json, or `unknown` when it cannot be read. */
function packageVersion(packageJson: URL): string {
  try {
    const { version } = JSON.parse(readFileSync(packageJson, 'utf-8')) as { version?: unknown };
    return typeof version === 'string' ? version : 'unknown';
  } catch {
    return 'unknown';
  }
}

/**
 * `agledger-verify <version> (@agledger/verify-core <version>)`, so an audit
 * record can name the verifier that produced it. verify-core's exports map
 * hides its package.json, so it is found from the resolved entry point.
 */
function versionLine(): string {
  const own = packageVersion(new URL('../package.json', import.meta.url));
  let core = 'unknown';
  try {
    core = packageVersion(new URL('../package.json', import.meta.resolve('@agledger/verify-core')));
  } catch {
    // Not resolvable from here; the version stays unknown.
  }
  return `agledger-verify ${own} (@agledger/verify-core ${core})\n`;
}

export function runCli(argv: readonly string[]): CliResult {
  let parsed: ParsedArgs;
  try {
    parsed = parseArgs(argv);
  } catch (err) {
    // Format is not known yet, so usage errors stay plain text.
    return {
      exitCode: EXIT_CANNOT_VERIFY,
      stdout: '',
      stderr: `${(err as Error).message}\n\n${HELP_TEXT}`,
    };
  }
  if (parsed.showHelp) {
    return { exitCode: EXIT_OK, stdout: HELP_TEXT, stderr: '' };
  }
  if (parsed.showVersion) {
    return { exitCode: EXIT_OK, stdout: versionLine(), stderr: '' };
  }
  if (!parsed.target) {
    return { exitCode: EXIT_CANNOT_VERIFY, stdout: '', stderr: `Missing <target>.\n\n${HELP_TEXT}` };
  }

  // A Node.js older than the floor does not compute ML-DSA, so any verdict it
  // reached on a current Server's output would be one nobody should act on:
  // say so before reading anything, and reach none.
  const belowFloor = runtimeBelowFloor();
  if (belowFloor !== null) {
    return cannotVerify(
      `NO VERDICT: ${belowFloorNotice(belowFloor)} Nothing was checked.`,
      parsed.reportFormat,
      { kind: 'runtime', nodeVersion: belowFloor.nodeVersion, floor: belowFloor.floor },
    );
  }

  const hasKeyPolicyFlags =
    parsed.keys !== null || parsed.requireKeyId !== null || parsed.requireSuppliedKeys;

  // Parsed before anything is read, so a mistyped pin is a usage error and
  // never a verdict: a run that silently dropped it would read as unanchored.
  let trustAnchors: string[];
  let distrustedKeys: DistrustedKey[];
  try {
    trustAnchors = parseTrustAnchors(parsed.trustAnchors).map((d) => `sha256:${d}`);
    distrustedKeys = parseDistrustedKeys(parsed.distrustedKeys);
  } catch (err) {
    if (err instanceof TypeError) return cannotVerify(flagMessage(err.message), parsed.reportFormat);
    throw err;
  }
  if (distrustedKeys.length > 0 && trustAnchors.length === 0) {
    return cannotVerify(
      '--distrusted-key acts only inside the key-statement walk, which runs from --trust-anchor; pass the pin as well.',
      parsed.reportFormat,
    );
  }
  try {
    assertNotPinnedAndDistrusted(trustAnchors, distrustedKeys);
  } catch (err) {
    if (err instanceof TypeError) return cannotVerify(flagMessage(err.message), parsed.reportFormat);
    throw err;
  }
  const missing = parsed.targets.filter((t) => !existsSync(t));
  if (missing.length > 0) {
    return cannotVerify(
      missing.length === 1
        ? `Cannot read ${missing[0]}: no such file or directory.`
        : `Cannot read ${missing.length} of the ${parsed.targets.length} targets, no such file or directory:\n${missing.map((m) => `  ${m}`).join('\n')}`,
      parsed.reportFormat,
    );
  }

  let agentKeys: AgentPublicKeyJwk[] | undefined;
  if (parsed.agentKeys !== null) {
    const loaded = loadAgentKeys(parsed.agentKeys);
    if (typeof loaded === 'string') return cannotVerify(loaded, parsed.reportFormat);
    agentKeys = loaded;
  }

  let federationKeys: FederationKeyEntry[] | undefined;
  if (parsed.federationKeys.length > 0 || parsed.federationKeyHistories.length > 0) {
    const loaded = parseFederationKeys(parsed.federationKeys);
    if (typeof loaded === 'string') return cannotVerify(loaded, parsed.reportFormat);
    const withHistory = attachFederationKeyHistories(loaded, parsed.federationKeyHistories);
    if (typeof withHistory === 'string') return cannotVerify(withHistory, parsed.reportFormat);
    federationKeys = withHistory;
  }

  let anchorDocuments: AnchorDocumentInput[] | undefined;
  if (parsed.anchorDocs.length > 0) {
    const loaded = loadAnchorDocuments(parsed.anchorDocs);
    if (typeof loaded === 'string') return cannotVerify(loaded, parsed.reportFormat);
    anchorDocuments = loaded;
  }

  let acknowledgements: AcknowledgementFiles | undefined;
  if (parsed.acknowledgements.length > 0) {
    const loaded = loadAcknowledgements(parsed.acknowledgements);
    if (typeof loaded === 'string') return cannotVerify(loaded, parsed.reportFormat);
    acknowledgements = loaded;
  }

  // The org-read log: a tree head, an inclusion proof against one, or pages
  // of its two listings.
  const readLog = readLogFiles(parsed.targets);
  if (readLog !== null) return verifyReadLogCli(readLog, parsed, { trustAnchors, distrustedKeys });
  const readLogFlags = readLogFlagsGiven(parsed);
  if (readLogFlags.length > 0) {
    return cannotVerify(`${readLogFlags.join(', ')} ${readLogFlags.length === 1 ? 'applies' : 'apply'} to the org-read log: a tree head of GET /v1/audit/org-reads/checkpoints as the target.`, parsed.reportFormat);
  }

  // Page files of the bulk or schema-chain export, or a directory of them.
  const walk = exportWalkFiles(parsed.targets);
  if (typeof walk === 'string') return cannotVerify(walk, parsed.reportFormat);
  if (walk !== null) return verifyWalkCli(walk, parsed, { trustAnchors, distrustedKeys, agentKeys, federationKeys, anchorDocuments, acknowledgements });
  if (parsed.checkpoints.length > 0) {
    return cannotVerify('--checkpoints applies to export walks (pages of GET /v1/audit-vault/export or GET /v1/audit-vault/schema-chain/export); a dump carries its own checkpoints, and an /audit-export embeds its chain\'s latest.', parsed.reportFormat);
  }
  if (parsed.targets.length > 1) {
    return cannotVerify(`Unexpected positional argument: ${parsed.targets[1]}. More than one target names the page files of one export walk.`, parsed.reportFormat);
  }

  // Directory -> full-vault dump.
  if (isDirectory(parsed.target)) {
    if (parsed.complianceRecords.length > 0) {
      return cannotVerify('--compliance-record applies to /audit-export files only; a dump carries no compliance record bodies to hold one to.', parsed.reportFormat);
    }
    const asOfError = parsed.asOf === null ? null : checkAsOf(parsed.asOf);
    if (asOfError !== null) return cannotVerify(asOfError, parsed.reportFormat);
    if (parsed.acknowledgements.length > 0) {
      return cannotVerify('--acknowledgements applies to /audit-export files and export walks; a dump holds the platform-ops chain whose RESTORE_EPOCH entries are the acknowledgements, verified with their links.', parsed.reportFormat);
    }
    if (parsed.expectedEntryCount !== null) {
      return cannotVerify(
        '--expected-entry-count applies to /audit-export files and schema-chain walks; a dump holds every chain of the installation, each held to its own checkpoints.',
        parsed.reportFormat,
      );
    }
    if (hasKeyPolicyFlags) {
      return cannotVerify(
        '--keys / --require-key-id / --require-supplied-keys apply to /audit-export files and export walks; a dump directory carries its own signed key history (vault_signing_keys.ndjson and vault_key_statements.ndjson). Pin it with --trust-anchor.',
        parsed.reportFormat,
      );
    }
    let report: VerifyReport;
    try {
      // Streamed, so a multi-GB audit_vault.ndjson is bounded by disk rather
      // than by Node's max string length.
      report = verifyDumpStreaming(parsed.target, undefined, {
        agentKeys,
        federationKeys,
        trustAnchors,
        distrustedKeys,
        allowAfterRetirement: parsed.allowAfterRetirement,
        ...(anchorDocuments !== undefined ? { anchorDocuments } : {}),
        ...(parsed.asOf !== null ? { asOf: parsed.asOf } : {}),
      });
    } catch (err) {
      // A TypeError here is the walk refusing a statement file it cannot
      // order (rows with and without created_at), or an --as-of earlier than
      // a row the dump holds: no verdict was reached.
      if (err instanceof DumpReadError) return cannotVerify(flagMessage(err.message), parsed.reportFormat);
      if (err instanceof TypeError) {
        return cannotVerify(`${parsed.target}: ${flagWording(flagMessage(err.message)).replace(/^verifyDump: /, '')}`, parsed.reportFormat);
      }
      throw err;
    }
    report = dumpReportWithFlags(report);
    const stdout =
      parsed.reportFormat === 'json'
        ? JSON.stringify(report, null, 2) + '\n'
        : formatDumpReportText(report, { agentKeysSupplied: agentKeys !== undefined, federationKeysSupplied: federationKeys !== undefined, listAnchors: parsed.listAnchors }) + '\n';
    return { exitCode: exitCodeFor(report.verdict, trustAnchors.length > 0), stdout, stderr: '' };
  }

  const exportAsOfError = parsed.asOf === null ? null : checkAsOf(parsed.asOf);
  if (exportAsOfError !== null) return cannotVerify(exportAsOfError, parsed.reportFormat);
  let complianceRecords: ComplianceRecordInput[] | undefined;
  if (parsed.complianceRecords.length > 0) {
    const loaded = loadComplianceRecords(parsed.complianceRecords);
    if (typeof loaded === 'string') return cannotVerify(loaded, parsed.reportFormat);
    complianceRecords = loaded;
  }

  // File -> parse JSON (from the embedded element when it is the HTML export), branch on exportMetadata.
  let raw: string;
  try {
    raw = readFileSync(parsed.target, 'utf-8');
  } catch (err) {
    return cannotVerify((err as Error).message, parsed.reportFormat);
  }
  if (looksLikeHtml(raw)) {
    try {
      raw = embeddedAuditExportJson(raw);
    } catch (err) {
      return cannotVerify(`Cannot read ${parsed.target}: ${(err as Error).message}.`, parsed.reportFormat);
    }
  }
  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(raw);
  } catch (err) {
    return cannotVerify(
      `Invalid JSON in ${parsed.target}: ${(err as Error).message}`,
      parsed.reportFormat,
    );
  }
  // A page of the cross-record exports is read as a walk above; one that
  // reaches here (an HTML export embedding one) gets verify-core's sentence.
  const otherExport = auditVaultExportKind(parsedJson);
  if (otherExport !== null) {
    return cannotVerify(`${parsed.target}: ${NOT_A_RECORD_EXPORT[otherExport]}`, parsed.reportFormat);
  }
  if (!looksLikeAuditExport(parsedJson)) {
    return cannotVerify(
      `${parsed.target} is not a dump directory, a record's audit export (exportMetadata + entries), nor a page of a walk of GET /v1/audit-vault/export or GET /v1/audit-vault/schema-chain/export. Run agledger-verify --help for usage.`,
      parsed.reportFormat,
    );
  }

  let publicKeys: Record<string, string> | ReadonlyArray<SuppliedKeyEntry> | undefined;
  if (parsed.keys !== null) {
    let rawKeys: string;
    try {
      rawKeys = readFileSync(parsed.keys, 'utf-8');
    } catch (err) {
      return cannotVerify((err as Error).message, parsed.reportFormat);
    }
    let parsedKeys: unknown;
    try {
      parsedKeys = JSON.parse(rawKeys);
    } catch (err) {
      return cannotVerify(
        `Invalid JSON in ${parsed.keys}: ${(err as Error).message}`,
        parsed.reportFormat,
      );
    }
    publicKeys = unwrapKeys(parsedKeys);
  }

  // verify-core throws TypeError when an input's shape is wrong: the --keys
  // file (e.g. {keyId: 42}, [null]), or the export itself (e.g. a
  // signingKeyStatements array). Surface it as a could-not-verify rather than a
  // stack trace, and add the --keys shape only when the --keys file is what
  // verify-core refused.
  let result: VerifyExportResult;
  // A permit's export also answers who asked for the action, who decided and
  // each use, read off the same verified chain.
  let permit: PermitEvidence | null = null;
  try {
    const verify = (data: Parameters<typeof verifyAuditExport>[0], options: Parameters<typeof verifyAuditExport>[1]): VerifyExportResult => {
      permit = isPermitExport(data) ? verifyPermitEvidence(data, options) : null;
      return permit?.chain ?? verifyAuditExport(data, options);
    };
    result = verify(parsedJson, {
      publicKeys,
      requireKeyId: parsed.requireKeyId ?? undefined,
      requireSuppliedKeys: parsed.requireSuppliedKeys,
      agentKeys,
      federationKeys,
      allowAfterRetirement: parsed.allowAfterRetirement,
      trustAnchors,
      distrustedKeys,
      ...(parsed.expectedEntryCount !== null ? { expectedEntryCount: parsed.expectedEntryCount } : {}),
      ...(anchorDocuments !== undefined ? { anchorDocuments } : {}),
      ...(complianceRecords !== undefined ? { complianceRecords } : {}),
      ...(parsed.asOf !== null ? { exportDate: parsed.asOf } : {}),
      ...(acknowledgements !== undefined ? { acknowledgements: acknowledgements.documents } : {}),
    });
  } catch (err) {
    if (err instanceof TypeError) {
      const keysFileRefused = publicKeys !== undefined && err.message.startsWith('verifyAuditExport: publicKeys');
      return cannotVerify(
        keysFileRefused
          ? `${err.message}\nThe --keys file must be a {keyId: SPKI-DER-base64} map or a list of {keyId, publicKey, ...} entries (the .data list from /v1/verification-keys).`
          : acknowledgementRefusal(err.message, acknowledgements?.files) ?? `${parsed.target}: ${flagWording(flagMessage(err.message)).replace(/^verifyAuditExport: /, '')}`,
        parsed.reportFormat,
      );
    }
    throw err;
  }
  // verify-core's result, verdict first (`valid` alone is true on a run that
  // anchored nothing), with its advice naming the flags.
  result = exportResultWithFlags(result);
  // A permit's export is judged as a permit: the chain can hold while what it
  // says about the permit does not (a decision by the party that asked, a use
  // the approval did not cover), and that reads FAIL. An unmet pin stays a
  // pin that was not met.
  const evidence = permit as PermitEvidence | null;
  if (evidence !== null) result = { ...result, verdict: evidence.verdict, valid: evidence.valid };
  const { verdict, ...rest } = result;
  const stdout =
    parsed.reportFormat === 'json'
      ? JSON.stringify({ verdict, ...rest, ...(evidence !== null ? { permit: permitReport(evidence) } : {}) }, null, 2) + '\n'
      : formatExportReportText(result, {
          agentKeysSupplied: agentKeys !== undefined,
          federationKeysSupplied: federationKeys !== undefined,
          ...(parsed.expectedEntryCount !== null ? { expectedEntryCount: parsed.expectedEntryCount } : {}),
          listAnchors: parsed.listAnchors,
          ...(evidence !== null ? { permitFailedChecks: evidence.failedChecks } : {}),
        }) + '\n' + (evidence !== null ? permitLines(evidence).join('\n') + '\n' : '');
  return { exitCode: exitCodeFor(verdict, trustAnchors.length > 0), stdout, stderr: '' };
}

/**
 * A permit's evidence as `--report-format json` reports it: everything but the
 * chain result and the verdict, which are the report's own top level, with
 * each check's detail naming this command's flags.
 */
export function permitReport(permit: PermitEvidence): Omit<PermitEvidence, 'chain' | 'verdict' | 'valid'> {
  const { chain: _chain, verdict: _verdict, valid: _valid, ...report } = permit;
  return { ...report, checks: report.checks.map((c) => ({ ...c, detail: flagWording(c.detail) })) };
}

/** The line under a FAIL headline when a permit check is what failed. */
export function permitFailureLine(failedChecks: readonly string[]): string {
  const evidenceChecks = failedChecks.filter((name) => name !== 'chain_intact');
  if (evidenceChecks.length === 0) return 'The permit\'s chain does not verify, so what its entries say is not proven.';
  return `What the entries say about the permit does not hold: ${evidenceChecks.join(', ')} failed. Each is listed under "Permit" below.`;
}

/** The permit headline: its consistency, then its status where the export establishes one. */
function permitHeadline(permit: PermitEvidence): string {
  const overall = permit.overall === 'consistent' ? 'CONSISTENT' : permit.overall === 'inconsistent' ? 'INCONSISTENT' : 'NOT PROVEN';
  if (permit.status !== null) return `Permit: ${overall}, ${permit.status}`;
  if (permit.lastEntryStatus === null) return `Permit: ${overall}`;
  const last = permit.tail.lastPosition !== null ? ` (entry ${permit.tail.lastPosition})` : '';
  return `Permit: ${overall}, ${permit.lastEntryStatus} at the last entry this export holds${last}; a later entry is not ruled out`;
}

const CHECK_MARK = { passed: 'ok  ', failed: 'FAIL', not_established: '?   ' } as const;

/** Who wrote a permit entry, in one phrase. */
function actorPhrase(actor: PermitEvidenceActor | null): string {
  if (actor === null) return 'an actor the entry does not name';
  const who = actor.oidcSub !== null
    ? `${actor.oidcSub}${actor.oidcIss !== null ? ` (${actor.oidcIss})` : ''}`
    : `${actor.role ?? 'key'} ${actor.ownerId ?? actor.keyId ?? 'unknown'}`;
  return actor.onBehalfOf !== null ? `${who}, on behalf of ${actor.onBehalfOf.sub} (${actor.onBehalfOf.iss})` : who;
}

/**
 * The permit section of the text report: the action, who asked, who decided,
 * each use, and the named checks over the chain, with the same check names
 * as `GET /v1/records/{id}/permit-evidence`.
 */
export function permitLines(permit: PermitEvidence): string[] {
  const lines = ['', permitHeadline(permit)];
  if (permit.actionDigest !== null) lines.push(`       Action digest: ${permit.actionDigest}`);
  const requester = permit.requestedBy;
  if (requester !== null) {
    const subject = typeof requester['subject'] === 'string' ? requester['subject'] : JSON.stringify(requester);
    const issuer = typeof requester['issuer'] === 'string' ? ` (${requester['issuer']})` : '';
    lines.push(`       Requested by: ${subject}${issuer}`);
  }
  if (permit.request !== null) {
    lines.push(`       Created: ${permit.request.requestedAt ?? 'at a time the entry does not give'} by ${actorPhrase(permit.request.actor)}`);
  }
  const d = permit.decision;
  lines.push(
    d.outcome === 'none'
      ? '       Decision: none'
      : `       Decision: ${d.outcome}${d.decidedAt !== null ? ` ${d.decidedAt}` : ''} by ${actorPhrase(d.actor)}` +
          (d.statement !== null ? `: ${JSON.stringify(d.statement)}` : ''),
  );
  if (d.outcome === 'approved') {
    lines.push(`       Approval: ${d.redemptionsAllowed ?? 'an unstated number of'} use(s)${d.deadline !== null ? `, until ${d.deadline}` : ''}`);
  }
  for (const r of permit.redemptions) {
    lines.push(`       Use ${r.redemptionNumber ?? '?'}: ${r.redeemedAt ?? 'at a time the entry does not give'}, request ${r.requestId ?? 'unnamed'}`);
  }
  if (permit.revocation !== null) {
    lines.push(
      `       Revoked:${permit.revocation.revokedAt !== null ? ` ${permit.revocation.revokedAt}` : ''} by ${actorPhrase(permit.revocation.actor)}` +
        (permit.revocation.reason !== null ? `: ${JSON.stringify(permit.revocation.reason)}` : ''),
    );
  }
  if (permit.expiry !== null) {
    lines.push(`       Expired:${permit.expiry.expiredAt !== null ? ` ${permit.expiry.expiredAt}` : ''}${permit.expiry.previousStatus !== null ? ` (was ${permit.expiry.previousStatus})` : ''}`);
  }
  for (const c of permit.checks) lines.push(`       ${CHECK_MARK[c.outcome]}  ${c.name}: ${flagWording(c.detail)}`);
  for (const n of permit.notChecked) lines.push(`       --    ${n.name}: ${n.detail}`);
  return lines;
}

/**
 * Accept the raw `GET /v1/verification-keys` response shape. That endpoint
 * returns an envelope `{ data: [{ keyId, publicKey, ... }], ... }`, not the
 * bare array its consumers expect, so unwrap `.data` so a file saved straight
 * from the endpoint verifies without hand-editing (same behavior as
 * `agledger verify --keys`). A bare `[{keyId, publicKey}]` list or a
 * `{keyId: base64}` map passes through untouched; verify-core then validates
 * the shape and throws on anything else.
 */
export function unwrapKeys(raw: unknown): Record<string, string> | ReadonlyArray<SuppliedKeyEntry> {
  if (
    raw &&
    typeof raw === 'object' &&
    !Array.isArray(raw) &&
    Array.isArray((raw as { data?: unknown }).data)
  ) {
    return (raw as { data: ReadonlyArray<SuppliedKeyEntry> }).data;
  }
  return raw as Record<string, string> | ReadonlyArray<SuppliedKeyEntry>;
}

const AGENT_KEYS_SHAPE =
  'The --agent-keys file must hold agent cert key JWKs ({"kty":"AKP","alg":"ML-DSA-87","pub":"..."}, {"kty":"EC","crv":"P-384","x":"...","y":"..."}, or for a cert issued before Server 4.0.0 {"kty":"OKP","crv":"Ed25519","x":"..."}): one JWK, a list of them, or a {"keys":[...]} JWK Set, where an entry may wrap its key as {"publicKeyJwk":{...}}.';

/**
 * Read an `--agent-keys` file into a list of JWKs, or return the usage-error
 * message. Accepts the same shapes as `agledger verify --agent-keys`: a single
 * JWK, a list of JWKs, or a `{keys: [...]}` JWK Set, where an entry that wraps
 * its key as `{ publicKeyJwk: {...} }` (how an agent records the key it sent at
 * cert exchange) is unwrapped. Every key is validated here, before any
 * verification runs, so a bad file is reported as a bad file in both modes
 * rather than as a verdict.
 */
export function loadAgentKeys(path: string): AgentPublicKeyJwk[] | string {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, 'utf-8'));
  } catch (err) {
    return `Cannot read --agent-keys file ${path}: ${(err as Error).message}`;
  }
  const list: unknown[] = Array.isArray(raw)
    ? raw
    : raw && typeof raw === 'object' && Array.isArray((raw as { keys?: unknown }).keys)
      ? (raw as { keys: unknown[] }).keys
      : [raw];
  if (list.length === 0) {
    return `The --agent-keys file ${path} holds no keys. ${AGENT_KEYS_SHAPE}`;
  }
  const jwks = list.map((entry) =>
    entry && typeof entry === 'object' && 'publicKeyJwk' in entry
      ? entry.publicKeyJwk
      : entry,
  ) as AgentPublicKeyJwk[];
  try {
    buildAgentKeyRegistry(jwks);
  } catch (err) {
    if (err instanceof TypeError) {
      return `Invalid --agent-keys file ${path}: ${err.message.replace(/^agentKeys\[(\d+)\]/, 'entry $1')}\n${AGENT_KEYS_SHAPE}`;
    }
    throw err;
  }
  return jwks;
}
