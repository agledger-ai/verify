/**
 * Wire shapes for the offline dump format.
 *
 * Each NDJSON file in a dump directory contains one row per line, where each
 * row is a JSON object matching one of the types below. Numbers that are
 * BIGINT in the database (`chain_position`, `tree_size`, `leaf_index`) are
 * serialized as JS numbers because we are far below 2^53; the dump tool is
 * responsible for narrowing.
 *
 * Timestamps are always ISO-8601 strings.
 *
 * **Format version: 2.0 (post COSE_Sign1 cutover).** Pre-2.0 dumps
 * carried `canonical_payload`, `hash_alg`, `signature`, `signature_alg`
 * fields. Post-2.0, those are replaced by a single `cose_sign1` field
 * carrying the base64-encoded canonical COSE_Sign1 envelope (RFC 9052) over
 * an in-toto v1 Statement payload, the chain trust root. A vault entry that
 * lacks `cose_sign1` carries no signed envelope (a Server that predates it,
 * or a removed column); this verifier refuses to parse it best-effort
 * (UNSUPPORTED_FORMAT).
 */
import type {
  AccountedEntry,
  AccountedEntryCode,
  CheckApplicability,
  DumpKeyStatementRow,
  FailureCode as CoreFailureCode,
  KeyTrustReport,
  OptionalCheck,
  Uncomputable,
  UncomputableAlgorithm,
  VerdictCap,
} from '@agledger/verify-core';
import type { BatchHeadDump, BatchLeafDump } from './batches.js';
import type { DumpAnchorsReport } from './dump-anchors.js';
import type { HistorySealDump, HistorySealLeafDump } from './history-seals.js';

/**
 * Every code this verifier reports. It is the shared `@agledger/verify-core`
 * taxonomy, which carries the dump-only codes too (the checkpoint, read-log and
 * key-statement findings), so every verifier reports from one list.
 */
export type FailureCode = CoreFailureCode;

/** One line of audit_vault.ndjson. */
export interface VaultEntryDump {
  id: string;
  /**
   * Null for schema-event entries (SCHEMA_REGISTERED / SCHEMA_IMPORTED /
   * SCHEMA_DIGEST_MISMATCH); those write to a per-enterprise chain keyed
   * by `payload.orgId`, not by record_id. Non-null for every other
   * entry type.
   */
  record_id: string | null;
  /**
   * Explicit chain identity emitted by the dump tool. Equals `record_id` for
   * per-record chains; `schema:${orgId ?? '__platform__'}` for schema-
   * event chains. Optional for backward compatibility with dumps produced
   * before v0.23.2; older dumps lack `chain_key` and the verifier falls back
   * to reconstructing it from `record_id` + `payload.orgId`.
   */
  chain_key?: string;
  entry_type: string;
  /** The entry's readable payload, a convenience view of what was signed.
   *  The signed form is `cose_sign1`. */
  payload: Record<string, unknown>;
  /** sha256 of the cose_sign1 envelope bytes. Chain linkage value. */
  payload_hash: string;
  previous_hash: string | null;
  chain_position: number;
  /** Base64-encoded canonical COSE_Sign1 (RFC 9052 §4.4, tag 18) envelope.
   *  REQUIRED in format 2.0. A row missing it is a pre-cutover shape and is
   *  rejected with UNSUPPORTED_FORMAT rather than parsed best-effort. */
  cose_sign1: string;
  signing_key_id: string | null;
  actor_key_id: string;
  actor_role: string;
  actor_owner_id: string;
  /** OIDC issuer URI when the request authenticated via an admin OIDC bearer.
   *  NULL on API-key paths + every older dump. Paired with
   *  `actor_oidc_sub` + `actor_oidc_synthesized` by the
   *  Server, which writes all three or none. Optional in the dump
   *  JSON for back-compat: older dumps omit the columns. */
  actor_oidc_iss?: string | null;
  actor_oidc_sub?: string | null;
  /** TRUE iff the Server itself populated the column pair AND wrote the
   *  same identity into the signed `predicate.on_behalf_of.oidc`.
   *  Drives the row-vs-signed cross-check (CHAIN_OIDC_ACTOR_MISMATCH); when
   *  TRUE the verifier requires row columns to equal the signed predicate,
   *  so column-DELETION tamper (the columns are NULLed on a synthesized row)
   *  surfaces as drift. FALSE on API-key paths and on caller-supplied RFC
   *  8693 delegation. Optional in the dump JSON for back-compat: older
   *  dumps lack the field and the verifier falls back to the
   *  older column-nullness guard. */
  actor_oidc_synthesized?: boolean;
  created_at: string;
}

/** One line of vault_checkpoints.ndjson. */
export interface VaultCheckpointDump {
  id?: string;
  /**
   * The Server requires a non-null uuid here even for chains whose rows carry
   * no record id, so a schema chain's checkpoint holds a *derived UUIDv8* hash
   * of the org id. That value matches no `audit_vault` row by inspection, which
   * is why the join must go through `chain_key` and not this column.
   */
  record_id: string;
  /**
   * Explicit chain identity, matching the `chain_key` on the covered
   * `audit_vault` rows. Equals `record_id` for per-record and platform-ops
   * chains; `schema:${orgId ?? '__platform__'}` for schema chains. Optional:
   * dumps produced before the producer emitted it fall back to `record_id`,
   * which is correct for every chain except schema chains.
   */
  chain_key?: string;
  chain_position: number;
  payload_hash: string;
  /** Base64-encoded canonical COSE_Sign1 envelope. The signature is inside. */
  cose_sign1: string;
  signing_key_id: string | null;
  created_at?: string;
}

/** One line of vault_signing_keys.ndjson. */
export interface SigningKeyDump {
  key_id: string;
  /** Base64 SPKI DER. */
  public_key: string;
  algorithm: string;
  status: 'active' | 'retired';
  /** Temporal-validity window, as the registry row lists it. Entries are held
   *  to it (CHAIN_KEY_NOT_YET_ACTIVE, CHAIN_KEY_EXPIRED) only when no walk ran;
   *  with `trustAnchors` an anchored key is held to the window its statements
   *  sign, and a column that differs is CHAIN_KEY_WINDOW_DRIFT. */
  activated_at?: string;
  retired_at?: string | null;
  retired_by?: string | null;
}

/**
 * One line of vault_key_statements.ndjson: a signed key statement (genesis,
 * succession, adoption or closure) as the Server stored it, with the write
 * time the trust walk orders by.
 */
export type KeyStatementDump = DumpKeyStatementRow;

/** One line of org_admin_reads.ndjson. */
export interface OrgAdminReadDump {
  id: string;
  org_id: string;
  caller_key_id: string;
  record_id: string;
  filter_applied: string;
  read_context: string;
  export_batch_id: string | null;
  read_at: string;
  leaf_index: number;
  /** RFC 9162 leaf hash of `cose_sign1`: hex(sha256(0x00 || bytes)). */
  leaf_hash: string;
  /** Base64-encoded canonical COSE_Sign1 envelope (org-read claim). */
  cose_sign1: string;
  /**
   * The person behind a read made with an admin OIDC bearer: the issuer and
   * subject the leaf signs as `predicate.on_behalf_of.oidc`. Null on a read
   * made with an API key; absent from dumps by Servers before 3.0.0. Held to
   * the signed pair (TENANT_READ_OIDC_MISMATCH).
   */
  actor_oidc_iss?: string | null;
  actor_oidc_sub?: string | null;
}

/** One line of org_admin_reads_checkpoints.ndjson. */
export interface OrgAdminReadsCheckpointDump {
  id: string;
  org_id: string;
  tree_size: number;
  root_hash: string;
  checkpoint_at: string;
  log_id: string;
  /** Base64-encoded canonical COSE_Sign1 envelope (vault-checkpoint claim
   *  over the RFC 9162 root of the first `tree_size` leaves). */
  cose_sign1: string;
  signing_key_id: string | null;
  witness_signature: string | null;
  witness_key_id: string | null;
  witness_cosigned_at: string | null;
}

/** Full loaded dump. */
export interface Dump {
  vaultEntries: VaultEntryDump[];
  vaultCheckpoints: VaultCheckpointDump[];
  signingKeys: SigningKeyDump[];
  keyStatements: KeyStatementDump[];
  orgAdminReads: OrgAdminReadDump[];
  orgAdminReadsCheckpoints: OrgAdminReadsCheckpointDump[];
  /** vault_batch_heads.ndjson; absent or empty on a dump from a Server that signs every entry itself. */
  batchHeads?: BatchHeadDump[];
  /** vault_batch_leaves.ndjson; one row per batched entry in the dump. */
  batchLeaves?: BatchLeafDump[];
  /** vault_history_seals.ndjson; absent or empty on a dump from a Server that has retired no classical key from an ML-DSA process. */
  historySeals?: HistorySealDump[];
  /** vault_history_seal_leaves.ndjson; one row per chain in the dump per seal. */
  historySealLeaves?: HistorySealLeafDump[];
}

export interface Failure {
  code: FailureCode;
  message: string;
  /** Record id (or schema chain key) for vault failures, org id for org-reads failures. */
  scopeId?: string;
  position?: number;
  leafIndex?: number;
  treeSize?: number;
  signingKeyId?: string;
}

/**
 * `failures` is CAPPED at MAX_REPORTED_FAILURES; `failureCount` is the true
 * total. A systemic problem on a large vault (a mishandled key rotation, a
 * truncated table) produces one failure per entry, and a 545k-row vault would
 * otherwise emit hundreds of megabytes of identical lines. Test the verdict
 * with `failureCount`, not `failures.length`.
 */
export interface VaultChainsReport {
  recordCount: number;
  entryCount: number;
  checkpointCount: number;
  /**
   * How many of the `recordCount` chains were compared with at least one
   * checkpoint. A checkpoint is what holds a chain's length: a chain cut
   * below one fails CHECKPOINT_ROW_MISSING. The remaining chains have no
   * checkpoint the dump was judged against (none written yet, or only ones
   * set aside), so their length is the dump's own.
   */
  checkpointedChainCount: number;
  /** Capped sample, oldest first. See MAX_REPORTED_FAILURES. */
  failures: Failure[];
  /** Total failures found, including any beyond the cap. */
  failureCount: number;
  /** Every distinct failure code found, including those of failures beyond the cap. */
  failureCodes: FailureCode[];
  /**
   * How many of `failureCount` are CHAIN_UNSUPPORTED_ALGORITHM: a signature
   * this host or this build could not compute.
   */
  uncomputableCount: number;
  /**
   * The algorithms of the agent and federation keys these chains were
   * checked under that this host or build cannot compute, empty when
   * `uncomputableCount` is 0. The report's `uncomputable.algorithms` adds the
   * vault keys' to these.
   */
  uncomputableAlgorithms: UncomputableAlgorithm[];
  /** The first failure found, listed or not; null when none. */
  firstFailure: Failure | null;
  /** The first failure found that is not CHAIN_UNSUPPORTED_ALGORITHM, listed or not; null when none. */
  firstRefutation: Failure | null;
  /**
   * Capped sample, oldest first, of entries a distrusted key signed that its
   * `distrustedKeys` entry and a retirement signed by a key the walk trusts
   * account for (`CHAIN_SIGNED_BY_DISTRUSTED_KEY`), as the Server's scan lists
   * them in `distrustedEntries`. They are not verified, they fail nothing, and
   * they do not count toward `signedEntries`. Empty without `distrustedKeys`.
   * Capped at MAX_REPORTED_FAILURES, as `failures` is.
   */
  accounted: AccountedEntry[];
  /** Total accounted entries, including any beyond the cap. */
  accountedCount: number;
  /**
   * Capped sample of checkpoints set aside the same way: signed by a
   * `distrustedKeys` key, verifying under it, and written inside what the
   * entry and the trusted retirement account for, as the Server's scan lists
   * them in `distrustedCheckpoints`. A checkpoint set aside is never evidence:
   * its position and hash are not compared with the chain. `position` is the
   * checkpoint's chain position.
   */
  accountedCheckpoints: AccountedEntry[];
  /** Total checkpoints set aside, including any beyond the cap. */
  accountedCheckpointCount: number;
  /**
   * Which input-gated checks ran. A check is `applied` when it ran on at least
   * one chain. `agent_signature` is `applied` once a cert key, from
   * `agentKeys` or from the dump (`certKeysFromChain`), matched at least one
   * Server-validated agent signature.
   */
  optionalChecks: Record<OptionalCheck, CheckApplicability>;
  /**
   * Agent signatures on the vault: `present` counts entries whose signed
   * payload carries `predicate.on_behalf_of.agent_signature`, `verified` those
   * re-checked against a cert key (supplied, or signed on the dump) and found
   * good. `present > verified` on a passing report means some were not checked
   * (no key for their cert, or a caller-asserted identity), never that they
   * failed.
   */
  agentSignatures: { present: number; verified: number };
  /**
   * Federation messages sealed on the vault (`payload.wire` on a receiving
   * Server's FEDERATION_* entries): `present` counts those on entries that
   * passed every other check, each held to its body hash and to its entry;
   * `verified` those whose signature was also re-checked under a
   * `federationKeys` entry for the sending hub; `failed` those that failed a
   * check (the body hash, the entry, or the signature under the hub's key).
   * `present - verified - failed` is the messages from a hub with no key.
   */
  federationWire: { present: number; verified: number; failed: number; afterRetirement: number };
  /**
   * Vault entries whose signature verified. Under a key walk each verified
   * under an anchored key; with none, the report's key trust is
   * `no_anchored_signature` and a pass is `unanchored`.
   */
  signedEntries: number;
  /** How many of `signedEntries` carry no signature of their own and verified through a signed batch head. */
  batchedEntries: number;
  /**
   * Batched entries no head in the dump covers yet, each written within 300
   * seconds before the newest head. Not verified, and not counted in
   * `signedEntries`; a dump taken again later carries their leaves.
   */
  pendingEntries: number;
  /** Rows in vault_batch_heads.ndjson. */
  batchHeadCount: number;
  /**
   * Entries an Ed25519, ES256 or ES384 key signed that sit at or below their
   * chain's leaf in the history seal covering that key. Zero when no seal
   * policy applied: no `trustAnchors`, or a walk that reaches no ML-DSA key.
   */
  sealedEntries: number;
  /**
   * Entries a classical key signed that no history seal covers. Valid, and
   * resting on their classical signature alone: a report with any reads
   * `unanchored`, never `trusted`. See `unsealedKeys`.
   */
  unsealedEntries: number;
  /**
   * Each classical key no seal covers, once, with what would seal it. A key
   * lands here through an entry or a vault checkpoint it signed.
   */
  unsealedKeys: Array<{ keyId: string; detail: string }>;
  /** Rows in vault_history_seals.ndjson. */
  historySealCount: number;
  /**
   * The anchor documents given (`anchorDocuments`) against the chains, or
   * null when none were given.
   */
  anchors: DumpAnchorsReport | null;
  /**
   * Cert public keys taken from the dump itself: the `publicKeyJwk` each
   * `EPHEMERAL_CERT_ISSUED` entry signs on the platform-ops chain, counted
   * once per key and only from a chain that verified clean. Used beside any
   * `agentKeys` the caller passed. Zero on an org-scoped dump, which leaves
   * that chain out, and for certs a Server older than 1.8.0 issued.
   */
  certKeysFromChain: number;
}

/**
 * A read-log leaf or tree head set aside: signed by a `distrustedKeys` key,
 * verifying under it, and written inside what that entry and the retirement a
 * trusted key signed account for. The Server's scan lists the same rows in
 * `orgAdminReads.distrustedEntries`. Listed, never verified, never a failure.
 * A leaf keeps its index, hash and claim checks; a tree head's leaf count and
 * root are not compared. `at` is the leaf index or the tree size.
 */
export interface AccountedReadLogEntry {
  code: AccountedEntryCode;
  orgId: string;
  kind: 'leaf' | 'checkpoint';
  at: number;
  keyId: string;
  detail: string;
}

export interface TenantAdminReadsReport {
  orgCount: number;
  leafCount: number;
  checkpointCount: number;
  witnessCosignedCheckpoints: Array<{ checkpointId: string; witnessKeyId: string }>;
  /** Capped sample, oldest first. See MAX_REPORTED_FAILURES. */
  failures: Failure[];
  /** Total failures found, including any beyond the cap. */
  failureCount: number;
  /** Every distinct failure code found, including those of failures beyond the cap. */
  failureCodes: FailureCode[];
  /** How many of `failureCount` are CHAIN_UNSUPPORTED_ALGORITHM (see the vault report). */
  uncomputableCount: number;
  /** The first failure found, listed or not; null when none. */
  firstFailure: Failure | null;
  /** The first failure found that is not CHAIN_UNSUPPORTED_ALGORITHM, listed or not; null when none. */
  firstRefutation: Failure | null;
  /** Capped sample of leaves and tree heads set aside. See {@link AccountedReadLogEntry}. */
  accounted: AccountedReadLogEntry[];
  /** Total leaves and tree heads set aside, including any beyond the cap. */
  accountedCount: number;
}

/**
 * The overall verdict.
 *
 *   - `trusted`: every check ran clean, and every signing key was anchored by
 *     signed key statements to a `trustAnchors` pin.
 *   - `unanchored`: every check ran clean, but no `trustAnchors` were given,
 *     so every key was taken from the dump's own `vault_signing_keys` and a key
 *     written into the database alone would pass. A pass, not a trusted one.
 *     A pinned run that reaches an ML-DSA key reads `unanchored` too when any
 *     entry rests on a classical key no history seal covers
 *     (`vault.unsealedKeys`). So does a pinned run that failed only because
 *     the pin was not met, or only because the pin predates the move to
 *     ML-DSA (`ok` false).
 *   - `unverifiable`: every failure is a signature under an algorithm this
 *     build supports and this host refused to compute
 *     (CHAIN_UNSUPPORTED_ALGORITHM, cause `host`), and there is at least one.
 *     Nothing was found wrong, and the signatures this host refused were not
 *     verified; `ok` is false. See
 *     `uncomputable`. A key of a type this build cannot compute (cause
 *     `build`) keeps the verdict `failed`.
 *   - `failed`: any other failure (see `failureCount` on each section and
 *     `keyTrust.findings`).
 */
export type Verdict = 'trusted' | 'unanchored' | 'unverifiable' | 'failed';

export interface VerifyReport {
  /**
   * False when anything failed, including on the `unverifiable` verdict and a
   * pinned `unanchored` one. Read `verdict` for what the run concluded.
   */
  ok: boolean;
  verdict: Verdict;
  /**
   * The failure to name first, null when nothing failed. On a `failed` report,
   * the first failure that is not a check this host or build could not compute
   * (vault, then org_admin_reads, then the key statements), so a host that
   * refuses an algorithm cannot hide the real break behind its own refusals.
   * Otherwise the first failure found.
   */
  brokenAt: Failure | null;
  /**
   * Each reason a dump that would read `trusted` reads `unanchored` with
   * nothing failed: an anchor above the last entry held of its chain with no
   * `asOf` given (reason `read_time_not_given`). Empty when none applies.
   */
  capped: VerdictCap[];
  /**
   * The signature checks that could not be computed on this host or by this
   * build, counted over both sections, and the algorithms of the keys behind
   * them (vault, agent and federation keys), on any verdict. Where the verdict
   * is `unverifiable`, `unverifiableDetail` from @agledger/verify-core gives
   * the sentence to show.
   */
  uncomputable: Uncomputable;
  /**
   * The key-statement walk: which keys the `trustAnchors` reach, and any
   * finding about the statements themselves (`KEY_STATEMENT_INVALID`,
   * `KEY_CLOSURE_INVALID`, `CHAIN_KEY_WINDOW_DRIFT`), each of which fails the
   * dump. `status` is `no_anchor` when no anchors were given.
   */
  keyTrust: KeyTrustReport;
  vault: VaultChainsReport;
  orgAdminReads: TenantAdminReadsReport;
}
