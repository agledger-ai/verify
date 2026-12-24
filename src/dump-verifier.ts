/**
 * Pure verification functions over an already-loaded dump. No I/O, no DB, no
 * global state.
 *
 * The per-record (and per-org schema-event) hash-chain walk is delegated
 * wholesale to `@agledger/verify-core`'s `verifyChain`, the single body of
 * logic the SDK /verify subpath, the CLI, and the MCP server all run. Each
 * grouped chain's rows are adapted into the core's `NormalizedEntry` shape,
 * carrying the dump-only inputs the export wire cannot: the binding-integrity
 * payload, the OIDC-actor columns, and the per-entry write time. The signing
 * key registry is built from the dump's `vault_signing_keys` with their
 * temporal windows, so binding-integrity, OIDC-actor cross-check, AND
 * temporal key-validity (CHAIN_KEY_NOT_YET_ACTIVE / CHAIN_KEY_EXPIRED) all come
 * from the core for free.
 *
 * Key anchoring is verify-core's walk too (`walkDumpKeys`). With
 * `trustAnchors`, the dump's `vault_key_statements` are walked in write order
 * (`created_at`, then the producer's `id` order) from the pinned SPKI digests,
 * and each key in the registry is marked anchored, unanchored or undecided, an
 * anchored key carrying the window its statements sign. Entries, vault
 * checkpoints, read-log leaves and read-log checkpoints under an unanchored key
 * fail CHAIN_SIGNING_KEY_UNANCHORED, CHECKPOINT_KEY_UNANCHORED,
 * TENANT_READ_KEY_UNANCHORED and TENANT_CHECKPOINT_KEY_UNANCHORED, as the
 * Server's scan grades them. Without anchors no walk runs, the registry rows
 * are taken as they stand, and a pass carries the verdict `unanchored`.
 *
 * What stays LOCAL to this package is the dump-structural work the core does
 * not model: the vault-checkpoint cross-check against the live chain, and the
 * org_admin_reads log (RFC 9162 leaf hashes and tree heads, via verify-core's
 * orgReadLeafHash / orgReadMerkleRoot) with its signed-tree-head and
 * fork-detection passes. They emit the canonical CHECKPOINT_* / TENANT_* codes.
 *
 * Unsigned rows follow the Server's one rule everywhere: the instant the
 * install began signing is the earliest `activated_at` in
 * `vault_signing_keys` (retired keys included; the dump always carries the
 * whole registry, even when scoped to one org). An unsigned chain entry, vault
 * checkpoint, read-log leaf or read-log checkpoint written at or after it is a
 * break, and so is an unsigned entry or leaf that follows a signed one in its
 * chain or log. Anything earlier is reduced coverage, not a break.
 *
 * The agent-signature check needs the cert public keys. A dump not scoped to
 * one org carries them: each `EPHEMERAL_CERT_ISSUED` entry on the platform-ops
 * chain signs its cert's `publicKeyJwk` (Servers from 1.8.0 on). They are
 * taken only from a chain this walk has itself verified clean, entry
 * signature included, and added to any keys the caller passes as `agentKeys`.
 *
 * Fail-closed posture:
 *   - A dump with zero vault entries is CHAIN_EMPTY, never a silent pass.
 *   - A vault entry lacking `cose_sign1` carries no signed envelope -> UNSUPPORTED_FORMAT;
 *     we do not parse it best-effort.
 *   - Temporal key-validity is enforced by feeding each entry's created_at and
 *     each key's window (signed, once anchored) into verifyChain.
 *   - A report with no `trustAnchors` never reads as trusted: a pass without
 *     them carries the verdict `unanchored`.
 */
import {
  applyKeyTrust,
  decodeSignedClaim,
  instantMs,
  readLogStampDisagreement,
  UNSIGNED_KID,
  uuidSubjectDigest,
  assertKnownOptions,
  assertNotPinnedAndDistrusted,
  buildAgentKeyRegistry,
  buildFederationKeyRegistry,
  buildKeyRegistry,
  computeKeyTrust,
  decodeCoseSign1,
  extractActorClaim,
  decodePredicate,
  ACCOUNTED_ENTRY_CODE,
  chainOfScope,
  describeUnsupportedAlgorithm,
  distrustAccounts,
  earliestKeyActivation,
  agentJwkThumbprint,
  agentJwkToSpki,
  extractKid,
  keyStatementFromDumpRow,
  orgReadLeafHash,
  orgReadMerkleRoot,
  parseTrustAnchors,
  placeInKeyWindow,
  reportKeyTrust,
  sealedVerdict,
  capVerdict,
  type VerdictCap,
  settleKeyTrust,
  trustKeyFromDumpRow,
  isVerifyingAsIfHostComputed,
  uncomputableAlgorithms,
  unverifiableVerdict,
  verifyAsIfHostComputed,
  hasComputableAnchor,
  pinReachesNoKey,
  anchorAlgorithms,
  verdictOf,
  verifyChain,
  verifyCoseSign1,
  writtenWhileSigning,
  type AccountedEntry,
  type AgentKeyEntry,
  type AgentPublicKeyJwk,
  type FederationKeyEntry,
  type ChainResult,
  type CheckApplicability,
  type DistrustedKey,
  type FailureCode,
  type KeyRegistry,
  type KeyTrust,
  type KeyTrustReport,
  type NormalizedEntry,
  type OptionalCheck,
  type UncomputableAlgorithm,
  type Verdict,
  type VerificationKey,
  type AnchorDocumentInput,
} from '@agledger/verify-core';
import type {
  Dump,
  Failure,
  KeyStatementDump,
  SigningKeyDump,
  OrgAdminReadDump,
  AccountedReadLogEntry,
  OrgAdminReadsCheckpointDump,
  TenantAdminReadsReport,
  VaultChainsReport,
  VaultCheckpointDump,
  VaultEntryDump,
  VerifyReport,
} from './types.js';
import { DumpBatches, batchChainKey } from './batches.js';
import { DumpHistorySeals, sealStanding, type HistorySealProofs } from './history-seals.js';
import { IssuerContinuity } from './issuer-continuity.js';
import { assertAnchorDocuments, DumpAnchors, readAsOf } from './dump-anchors.js';

/** Options for the vault-chain walk. */
export interface VaultChainOptions {
  /**
   * Public keys of agent ephemeral certs, as JWKs: the `publicKeyJwk`
   * an agent sent to `POST /v1/auth/oidc/cert`, also the `cnf.jwk` claim inside
   * the `certJws`. Needed for certs the dump does not sign a key for: every
   * cert on an org-scoped dump (which leaves out the platform-ops chain), and
   * certs issued by a Server older than 1.8.0. The keys a dump does carry
   * are used without being passed here. Where an entry's signed
   * payload carries a Server-validated `predicate.on_behalf_of.agent_signature`
   * whose sealed cert thumbprint matches one of these keys, the signature is
   * re-verified offline; one that does not verify fails
   * `CHAIN_AGENT_SIGNATURE_INVALID`. A key is matched only through the
   * thumbprint the entry signed, so a key for another cert matches nothing.
   * Each key is a bare JWK or an entry wrapping it as
   * `{ publicKeyJwk: {...} }` (how an agent records the key it sent, beside
   * its `certId`); only the JWK is read. Anything that is not an agent cert
   * key JWK throws `TypeError`.
   */
  agentKeys?: ReadonlyArray<AgentPublicKeyJwk | AgentKeyEntry>;
  /**
   * Federation keys of the Servers this one peers with, keyed by hub id:
   * `{ [hubId]: publicKey }` or `[{ hubId, publicKey }]`, each as the peer
   * registered it at handshake: ML-DSA-87 or ES384 as base64 SPKI DER, or the
   * Ed25519 key of a Server before 4.0.0 (base64 SPKI DER, or base64 of the
   * raw 32 bytes). Take them from the peer's operator, not from this Server. A
   * receiving Server's FEDERATION_* entries seal the peer's message as the
   * peer signed it (`payload.wire`); every sealed message is held to its body
   * hash and to its entry, and one from a hub listed here also has its
   * signature re-verified under that key (`CHAIN_FEDERATION_WIRE_INVALID` on
   * failure). Anything that is not a federation key throws `TypeError`.
   */
  federationKeys?: Readonly<Record<string, string>> | ReadonlyArray<FederationKeyEntry>;
  /**
   * A sealed federation message signed by a peer key more than 300 seconds
   * after that key's retirement fails `CHAIN_FEDERATION_WIRE_INVALID`. With
   * `true` it verifies and is counted in `federationWire.afterRetirement`,
   * for a peer that kept signing briefly after rotating because its process
   * had not restarted. Default `false`.
   */
  allowAfterRetirement?: boolean;
  /**
   * Anchor documents read from the anchor bucket, each as
   * `{ source, document, objectKey? }` with `document` the parsed JSON. Each
   * is compared with the chain its checkpoint signs (`vault.anchors`), and the
   * platform-ops chain's RESTORE_EPOCH acknowledgements account for what they
   * cover. An unaccounted cut, rewrite or fork fails ANCHOR_CHAIN_CUT,
   * ANCHOR_CHAIN_REWRITTEN or ANCHOR_FORK.
   */
  anchorDocuments?: ReadonlyArray<AnchorDocumentInput>;
  /**
   * When the dump was read, as an RFC 3339 instant. Anchors signed after it
   * are listed and not judged. With none, an anchor above a chain's last
   * entry is listed as `no_read_time`. A time earlier than the signed iat of
   * an entry or checkpoint the dump holds throws `TypeError` naming it.
   */
  asOf?: string;
}

/** Inputs to the key-statement walk (see {@link walkDumpKeys}). */
export interface KeyTrustOptions {
  /**
   * SPKI digests of vault keys held or taken out of band, `sha256:<64 hex>`:
   * the installer prints the first key's, and the Server's
   * `signing-key-digest.js` derives one from any key. The dump's key
   * statements are walked from them, and a key they do not reach anchors
   * nothing it signed. Nothing in the dump is ever an anchor. Omitted or
   * empty, no walk runs and a pass carries the verdict `unanchored`.
   */
  trustAnchors?: readonly string[];
  /**
   * The operator's `VAULT_DISTRUSTED_KEYS`: `sha256:<64 hex>`, optionally
   * `@<RFC 3339 instant>`, as strings or parsed entries. What such a key
   * stored from the instant on (with none, from the retirement a trusted key
   * signed for it) counts for nothing in the walk. Requires `trustAnchors`.
   */
  distrustedKeys?: ReadonlyArray<string | DistrustedKey>;
}

/** Options for {@link verifyDump} and `verifyDumpStreaming`. */
export interface VerifyDumpOptions extends VaultChainOptions, KeyTrustOptions {}

const DUMP_OPTIONS = ['agentKeys', 'federationKeys', 'allowAfterRetirement', 'anchorDocuments', 'asOf', 'trustAnchors', 'distrustedKeys'] as const satisfies ReadonlyArray<keyof VerifyDumpOptions>;

/**
 * Throw `TypeError` on an option {@link verifyDump} does not read, so a
 * misspelt one cannot switch a check off without a word.
 */
export function assertDumpOptions(fn: string, options: unknown): void {
  assertKnownOptions(fn, options, DUMP_OPTIONS);
  const o = options as VaultChainOptions;
  assertAnchorDocuments(o.anchorDocuments);
  readAsOf(o.asOf);
}

/**
 * Throw `TypeError` on a malformed anchor or distrusted key, on
 * `distrustedKeys` without `trustAnchors`, and on a pinned key distrusted with
 * no instant (the Server refuses to start with that pair). A pin beside a
 * dated entry (`sha256:<hex>@<instant>`) is taken. Needs nothing from the
 * dump, so a caller can run it before reading one.
 */
export function assertKeyTrustOptions(options: KeyTrustOptions): void {
  const anchors = options.trustAnchors ?? [];
  const distrusted = options.distrustedKeys ?? [];
  parseTrustAnchors(anchors);
  if (anchors.length === 0 && distrusted.length > 0) {
    throw new TypeError('distrustedKeys act only inside the key-statement walk, which runs from trustAnchors; pass trustAnchors as well.');
  }
  assertNotPinnedAndDistrusted(anchors, distrusted);
}

/**
 * The dump's key registry after the trust walk, shared by the vault and
 * read-log passes so both grade against the same verdict on each key.
 */
export interface DumpKeyTrust {
  /** Every `vault_signing_keys` row, marked with the walk's `trust` when one ran. */
  registry: KeyRegistry;
  report: KeyTrustReport;
  /**
   * When the install began signing: the earliest `activated_at` across the
   * registry rows (retired keys included, as the Server reads them) and, once the walk ran, across the activations the anchored
   * keys' statements sign.
   */
  signingSince: string | null;
  /**
   * The walk itself, null when no `trustAnchors` were given. The history
   * seals are judged against it: with none, no entry is held to a seal.
   */
  trust?: KeyTrust | null;
  /** The `trustAnchors` the walk ran from; empty when none were given. */
  anchors?: readonly string[];
}

/**
 * Upper bound on failures carried in a report. A systemic problem on a large
 * vault yields one failure per entry, so an uncapped list is both a multi-GB
 * allocation and an unreadable report. The sink keeps the first
 * MAX_REPORTED_FAILURES as a sample and counts every one.
 */
export const MAX_REPORTED_FAILURES = 1000;

/** Keeps the first MAX_REPORTED_FAILURES items and counts every one. */
class CappedSink<T> {
  readonly listed: T[] = [];
  count = 0;

  push(item: T): void {
    this.count++;
    if (this.listed.length < MAX_REPORTED_FAILURES) this.listed.push(item);
  }
}

/**
 * Also keeps every distinct code, counts the could-not-compute ones, and holds
 * the first failure and the first that is not a could-not-compute, past the
 * cap: on a large vault a host that refuses the algorithm can fill the listed
 * sample before the real break is reached.
 */
class FailureSink extends CappedSink<Failure> {
  readonly codes = new Set<FailureCode>();
  uncomputable = 0;
  first: Failure | null = null;
  firstRefutation: Failure | null = null;

  override push(item: Failure): void {
    super.push(item);
    this.codes.add(item.code);
    this.first ??= item;
    if (item.code === 'CHAIN_UNSUPPORTED_ALGORITHM') this.uncomputable++;
    else this.firstRefutation ??= item;
  }
}

/**
 * Build the dump's key registry and, given `trustAnchors`, run verify-core's
 * trust walk over its key statements in write order, marking each key
 * anchored, unanchored or undecided. Throws `TypeError` on a malformed anchor
 * or distrusted key, on `distrustedKeys` without `trustAnchors`, on a pinned
 * key distrusted with no instant, and on a statement file the walk
 * cannot order (rows with and without `created_at`).
 */
export function walkDumpKeys(
  signingKeys: readonly SigningKeyDump[],
  keyStatements: readonly KeyStatementDump[] = [],
  options: KeyTrustOptions = {},
): DumpKeyTrust {
  assertKeyTrustOptions(options);
  const anchors = options.trustAnchors ?? [];
  const distrusted = options.distrustedKeys ?? [];
  let registry = buildVaultKeyRegistry(signingKeys);
  let trust: KeyTrust | null = null;
  if (anchors.length > 0) {
    trust = computeKeyTrust({
      keys: signingKeys.map(trustKeyFromDumpRow),
      statements: keyStatements.map(keyStatementFromDumpRow),
      trustAnchors: anchors,
      distrustedKeys: distrusted,
    });
    registry = applyKeyTrust(registry, trust);
  }
  // The registry's activated_at columns are unsigned: a writer who strips or
  // moves them later would switch the unsigned-row rule off. With a walk, the
  // activations the anchored keys' statements sign count too, and the earliest
  // of all of them stands, so neither source can loosen the rule.
  const signed = trust === null ? [] : [...trust.byDigest.values()].filter((k) => k.trusted);
  const signingSince = earliestKeyActivation([
    ...signingKeys.map((k) => ({ activatedAt: k.activated_at ?? null })),
    ...signed,
  ]);
  return { registry, report: reportKeyTrust(registry, trust, null), signingSince, trust, anchors };
}

function buildVaultKeyRegistry(keys: readonly SigningKeyDump[]): KeyRegistry {
  const verificationKeys: VerificationKey[] = keys.map((k) => ({
    keyId: k.key_id,
    spkiBase64: k.public_key,
    // The registry row's DECLARED algorithm. verify-core cross-checks it
    // against what the SPKI key material actually commits to; a row that lies
    // about its own key fails CHAIN_ALG_MISMATCH.
    algorithm: k.algorithm,
    source: 'embedded',
    activatedAt: k.activated_at,
    retiredAt: k.retired_at ?? null,
  }));
  return buildKeyRegistry(verificationKeys);
}

/** The entry type that records a cert's issuance, with its public key signed in. */
const CERT_ISSUED = 'EPHEMERAL_CERT_ISSUED';

/**
 * Add to `registry` the cert public keys a verified chain signs, and return how
 * many were new. Called only for a chain that verified with no failure, its
 * checkpoints included, and reads only entries whose vault signature checked
 * `ok`, so every key taken is one the Server signed and nobody changed since.
 * The key is read from the signed predicate, not the row copy. It is filed
 * under its own JWK thumbprint, which is how a sealed agent signature
 * names its cert, so a key can only ever check the signatures made under it.
 */
function harvestCertKeys(
  chain: readonly VaultEntryDump[],
  result: ChainResult,
  registry: Map<string, string>,
): number {
  let added = 0;
  chain.forEach((row, i) => {
    if (result.entries[i]?.signature !== 'ok') return;
    const parts = decodeCoseSign1(Buffer.from(row.cose_sign1, 'base64'));
    const predicate = parts ? decodePredicate(parts.payloadBstr) : null;
    if (predicate?.['entry_type'] !== CERT_ISSUED) return;
    const payload = predicate['payload'];
    const jwk =
      payload !== null && typeof payload === 'object' && !Array.isArray(payload)
        ? (payload as Record<string, unknown>)['publicKeyJwk']
        : undefined;
    const thumbprint = agentJwkThumbprint(jwk);
    const spki = agentJwkToSpki(jwk);
    if (thumbprint === null || spki === null || registry.has(thumbprint)) return;
    registry.set(thumbprint, spki);
    added++;
  });
  return added;
}


/**
 * The kid an unsigned COSE_Sign1 carries, as the Server writes it (eight zero
 * bytes, hex). A read-log leaf has no signing-key column, so the envelope's
 * kid is the only unsigned marker it has.
 */

/**
 * The bytes of a row's cose_sign1 column. The Server never writes it null, so
 * a row without one was edited: it reads as empty bytes, which no leaf hash
 * matches and no claim decodes from, rather than throwing out of the walk.
 */
function envelopeBytes(coseSign1: unknown): Buffer {
  return typeof coseSign1 === 'string' ? Buffer.from(coseSign1, 'base64') : Buffer.alloc(0);
}


const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/**
 * Compare an envelope's signed claim with what its row says, field by field,
 * and name the first that differs: `null` when every one agrees. An envelope
 * that does not decode as a claim is named as such. The row columns are what
 * the hash and root cross-checks read, so without this a rewritten column
 * beside an intact envelope, or a fabricated row over any envelope, passed.
 */
function claimDisagreement(
  coseSign1: string | null | undefined,
  expect: (claim: NonNullable<ReturnType<typeof decodeSignedClaim>>) => Array<[string, unknown, unknown]>,
  stamp?: { field: string; value: unknown },
): string | null {
  const claim = decodeSignedClaim(envelopeBytes(coseSign1));
  if (claim === null) return 'cose_sign1 does not decode as a signed AGLedger claim';
  for (const [field, signed, row] of expect(claim)) {
    if (signed !== row) return `the signed ${field} ${JSON.stringify(signed ?? null)} is not the row's ${JSON.stringify(row ?? null)}`;
  }
  // A read-log row's time is stamped by the database when it is written,
  // after the claim was signed: held to the signed iat as verify-core's
  // read-log readers hold it.
  return stamp === undefined ? null : readLogStampDisagreement(stamp.field, claim.iat, stamp.value);
}

/**
 * Look up the key a checkpoint or read-log row names and apply the walk's
 * verdict on it, in the Server's order: a key the registry does not hold, then
 * one nothing anchors, then one only a signature this host cannot compute
 * reaches. Returns the key to verify under, or the failure to report.
 */
function signingKeyFor(
  registry: KeyRegistry,
  keyId: string,
  unanchoredCode: FailureCode,
  at: string,
  what: string,
): VerificationKey | { code: FailureCode; message: string } {
  const key = registry.get(keyId);
  if (!key) return { code: 'CHAIN_SIGNATURE_MISSING_KEY', message: `${at}: ${what} "${keyId}" not in dumped key registry` };
  if (key.trust === 'unanchored') {
    return {
      code: unanchoredCode,
      message: `${at}: ${what} "${keyId}" is in the dumped key registry, but no signed key statement links it to a trust anchor, so a row written into the database alone could have put it there`,
    };
  }
  return key;
}

/**
 * Judge a signed row under `key`: a signature that failed on its own bytes
 * (the all-zero sentinel, a wrong length, a header `alg` the key cannot
 * produce, or a computed signature that did not verify) first, then the
 * key's window, and only then that this host could not compute the
 * signature, or could not establish the key (a key reached only through a
 * statement it could not check). The checks that need no computation run
 * whatever this host computes, so a row they refute names that failure.
 * Null when the row holds.
 */
function judgeSignedRow(
  key: VerificationKey,
  outcome: ReturnType<typeof verifyCoseSign1>,
  writtenAt: unknown,
  what: string,
  at: string,
  codes: { invalid: FailureCode; notYetActive: FailureCode; expired: FailureCode },
): { code: FailureCode; message: string } | null {
  if (outcome !== 'ok' && outcome !== 'unsupported-key-algorithm') {
    return { code: codes.invalid, message: `${at}: COSE_Sign1 signature does not verify (${outcome})` };
  }
  const window = keyWindowFailure(key, writtenAt, what, at, codes);
  if (window !== null) return window;
  if (key.trust === 'undecided') {
    return {
      code: 'CHAIN_UNSUPPORTED_ALGORITHM',
      message: `${at}: the signature could NOT BE CHECKED. Key ${key.keyId} is reached only through a key statement signed under an algorithm this host cannot compute; verify the dump on a host that can`,
    };
  }
  if (outcome === 'unsupported-key-algorithm') {
    return { code: 'CHAIN_UNSUPPORTED_ALGORITHM', message: `${at}: this ${what.toLowerCase()}'s signature could NOT BE CHECKED. Its signing key ${key.keyId} ${describeUnsupportedAlgorithm(key.spkiBase64)}` };
  }
  return null;
}

/**
 * The key a signed row is set aside under, when a `distrustedKeys` entry and
 * the retirement a trusted key signed account for it (verify-core's
 * `distrustAccounts`) and its signature verifies under that key; null
 * otherwise. A row set aside is listed, never verified, and never evidence:
 * no hash, root or claim of it is read, so the holder of a leaked key cannot
 * use one to raise a finding on an intact chain or log. The Server's scan
 * lists the same rows in `distrustedCheckpoints` and
 * `orgAdminReads.distrustedEntries`.
 */
function setAsideUnder(registry: KeyRegistry, keyId: string, writtenAt: unknown, coseSign1: unknown): VerificationKey | null {
  const key = registry.get(keyId);
  if (!key || !distrustAccounts(key, writtenAt)) return null;
  return verifyCoseSign1(envelopeBytes(coseSign1), key.spkiBase64) === 'ok' ? key : null;
}

/** Why a row signed under a distrusted key is set aside, for the report. */
function setAsideDetail(what: string, writtenAt: unknown, key: VerificationKey): string {
  return `${what} written ${String(writtenAt)} is signed by key ${key.keyId}, which distrustedKeys names, before ${key.distrustSpan?.retiredAt ?? 'its retirement'}, when a key the walk trusts retired it: the distrust entry accounts for it. Not verified, and not a failure.`;
}

/**
 * Hold a row whose signature verified to its key's signed window, by the time
 * the row was written.
 * Runs after the signature check, as the Server orders it. A row whose time
 * cannot be read where its key has a window fails closed.
 */
function keyWindowFailure(
  key: VerificationKey,
  writtenAt: unknown,
  what: string,
  at: string,
  codes: { notYetActive: FailureCode; expired: FailureCode },
): { code: FailureCode; message: string } | null {
  const placed = placeInKeyWindow(key, writtenAt, what);
  switch (placed.placement) {
    // 'accounted' is past the distrust instant with a verifying signature: set
    // aside before this is reached, so nothing is left to report here.
    case 'inside':
    case 'accounted':
      return null;
    case 'not-yet-active':
      return { code: codes.notYetActive, message: `${at}: ${placed.detail}` };
    case 'expired':
      return { code: codes.expired, message: `${at}: ${placed.detail}` };
    case 'unplaceable':
      return { code: 'CHAIN_MALFORMED_ENTRY', message: `${at}: ${placed.detail}` };
  }
}

/**
 * How many checkpoints a `distrustedKeys` entry accounts for may sit above
 * the newest one it does not, before the chain is reported
 * (CHECKPOINT_ACCOUNTED_RUN_EXCEEDED). The Server's bound.
 */
export const ACCOUNTED_CHECKPOINT_RUN_CAP = 1000;

/**
 * The chain identity of one vault row. Two chain shapes exist in `audit_vault`:
 *   - **Per-record** (record_id NOT NULL): the normal lifecycle chain for one
 *     record. Group key = record_id.
 *   - **Per-enterprise schema-event** (record_id IS NULL): SCHEMA_REGISTERED /
 *     SCHEMA_IMPORTED / SCHEMA_DIGEST_MISMATCH entries keyed by `payload.orgId`.
 *     Group key = `schema:${orgId ?? '__platform__'}`.
 *
 * Identity source (v0.23.2+): the dump tool emits an explicit `chain_key`
 * column carrying the canonical group identity. Legacy fallback for pre-v0.23.2
 * dumps reconstructs it from record_id + payload.orgId.
 */
function chainKeyOf(e: VaultEntryDump): string {
  if (e.chain_key != null) return String(e.chain_key);
  if (e.record_id != null) return String(e.record_id);
  const orgId = e.payload !== null && typeof e.payload === 'object' ? e.payload['orgId'] : undefined;
  // The legacy wire value is stringified as it always was; its type is not narrowed here.
  // oxlint-disable-next-line typescript/no-base-to-string -- orgId is an unvalidated payload value and String() is the documented legacy fallback
  return `schema:${orgId == null ? '__platform__' : String(orgId)}`;
}

/**
 * The chain identity of one checkpoint, which is NOT always its `record_id`.
 * A schema chain's checkpoint carries a derived UUIDv8 in `record_id` (the
 * Server needs a non-null uuid for a chain whose rows have none), so joining on
 * that column strands the checkpoint and reports CHECKPOINT_ROW_MISSING against
 * a perfectly healthy vault. The producer emits `chain_key` to carry the real
 * identity; fall back to `record_id` for dumps taken before it did, which is
 * correct for every chain except schema chains.
 */
function checkpointChainKeyOf(cp: VaultCheckpointDump): string {
  // A checkpoint with neither key is malformed; it groups under '' so it
  // still surfaces as an orphan rather than joining a real chain.
  return String(cp.chain_key ?? cp.record_id ?? '');
}

/**
 * The order rows are walked in: by `column` where it is a safe integer, a row
 * whose value is not after every one whose is, ties in file order. Such a row
 * then fails its position or index check where it lands.
 */
function byIntegerColumn<T>(rows: T[], column: (row: T) => unknown): void {
  const key = (row: T): number => {
    const v = column(row);
    return Number.isSafeInteger(v) ? (v as number) : Number.POSITIVE_INFINITY;
  };
  const keyed = rows.map((row, at) => ({ row, at, k: key(row) }));
  keyed.sort((a, b) => (a.k === b.k ? a.at - b.at : a.k < b.k ? -1 : 1));
  keyed.forEach(({ row }, i) => { rows[i] = row; });
}

/**
 * How a chain is named in failure messages. A per-record chain key IS a record
 * id, so "Record <uuid>" is a lookup an auditor can act on. A schema chain
 * key is not: labelling it that way sent auditors to /v1/records/{id} for a
 * 404, so it is named as the chain it actually is.
 */
function chainLabel(chainKey: string): string {
  return chainKey.startsWith('schema:') ? `Chain ${chainKey}` : `Record ${chainKey}`;
}

/** Adapt a dump vault row into the verify-core normalized entry shape, carrying
 *  the dump-only inputs (binding, oidcActor, actorAttribution, createdAt). */
function toNormalizedEntry(scopeId: string, e: VaultEntryDump, batches: DumpBatches): NormalizedEntry {
  return {
    scopeId,
    // A batch or history-seal leaf hashes the chain's uuid, which for a
    // schema chain is not the key its rows are grouped under. The platform-ops
    // chain is grouped under the all-zero uuid, the key its seal leaf carries.
    batchChainKey: batchChainKey(scopeId),
    batch: batches.proofFor(scopeId, e.chain_position),
    chainPosition: e.chain_position,
    payloadHash: e.payload_hash,
    previousHash: e.previous_hash,
    coseSign1: e.cose_sign1,
    signingKeyId: e.signing_key_id,
    createdAt: e.created_at,
    binding: {
      recordId: e.record_id,
      entryType: e.entry_type,
      payload: e.payload,
    },
    oidcActor: {
      iss: e.actor_oidc_iss ?? null,
      sub: e.actor_oidc_sub ?? null,
      synthesized: e.actor_oidc_synthesized,
    },
    // The actor columns a report displays as "who did this" are
    // signature-covered (CWT_Claims label 15 -> -65539), so the core
    // cross-checks them rather than taking them on trust. Required in the
    // dump shape, so this check is always applicable on the dump path.
    actorAttribution: {
      actorId: e.actor_key_id,
      actorRole: e.actor_role,
      actorOwnerId: e.actor_owner_id,
    },
  };
}

/** Translate a verify-core ChainResult into this package's flat Failure list,
 *  preserving the canonical code + a dump-flavored message. */
function collectChainFailures(scopeId: string, result: ChainResult, failures: FailureSink): void {
  for (const entry of result.entries) {
    if (entry.valid || !entry.failure) continue;
    failures.push({
      code: entry.failure.code,
      message: `${chainLabel(scopeId)} pos ${entry.position}: ${entry.failure.detail}`,
      scopeId,
      position: entry.position,
    });
  }
}

/**
 * Cross-check one chain's checkpoints against its rows. A checkpoint outlives
 * the removal of the chain entries it anchors, so a chain shorter than (or hash-mismatched
 * with) its anchor is evidence of out-of-band tampering. Dump-structural, so it
 * stays local rather than moving into verify-core.
 *
 * `chain` must already be sorted by chain_position; the anchor is looked up
 * positionally.
 */
function verifyChainCheckpoints(
  chain: readonly VaultEntryDump[],
  checkpoints: readonly VaultCheckpointDump[],
  keys: DumpKeyTrust,
  failures: FailureSink,
  accounted: CappedSink<AccountedEntry>,
  seals: { holder: DumpHistorySeals; proofs: HistorySealProofs; unsealed: (keyId: string, detail: string) => void } | null = null,
): { held: boolean } {
  const { signingSince } = keys;
  const setAside = new Set<VaultCheckpointDump>();
  // Whether the chain was compared with at least one checkpoint, which is
  // what holds its length: one set aside is never compared with anything.
  const judged = { held: false };
  for (const cp of checkpoints) {
    const chainKey = checkpointChainKeyOf(cp);
    const label = chainLabel(chainKey);
    // Set aside before anything about the row or the chain is read.
    if (cp.signing_key_id != null) {
      const under = setAsideUnder(keys.registry, cp.signing_key_id, cp.created_at, cp.cose_sign1);
      if (under !== null) {
        setAside.add(cp);
        accounted.push({
          code: ACCOUNTED_ENTRY_CODE,
          ...chainOfScope(chainKey),
          scopeId: chainKey,
          position: cp.chain_position,
          keyId: under.keyId,
          detail: setAsideDetail('Checkpoint', cp.created_at, under),
        });
        continue;
      }
    }
    judged.held = true;
    const entry = chain[cp.chain_position - 1];
    if (!entry) {
      failures.push({
        code: 'CHECKPOINT_ROW_MISSING',
        message: `${label}: checkpoint at position ${cp.chain_position} has no matching audit_vault row (chain length ${chain.length})`,
        scopeId: chainKey,
        position: cp.chain_position,
      });
      continue;
    }
    if (entry.payload_hash !== cp.payload_hash) {
      failures.push({
        code: 'CHECKPOINT_HASH_MISMATCH',
        message: `${label} pos ${cp.chain_position}: checkpoint payload_hash does not match audit_vault row`,
        scopeId: chainKey,
        position: cp.chain_position,
      });
      continue;
    }

    // The claim signed in the checkpoint, held to the row: after the row and hash
    // cross-checks and before anything about the key, as the Server orders it.
    const vaultClaim = claimDisagreement(cp.cose_sign1, (c) => [
      ['position', c.position, cp.chain_position],
      ['chain_tip_hash', c.predicate['chain_tip_hash'], `sha256:${cp.payload_hash}`],
      ['subject digest', c.subjectSha256, uuidSubjectDigest(cp.record_id)],
      ['kid', c.kid, cp.signing_key_id ?? UNSIGNED_KID],
    ]);
    if (vaultClaim !== null) {
      failures.push({
        code: 'CHECKPOINT_CLAIM_MISMATCH',
        message: `${label} pos ${cp.chain_position}: checkpoint claim does not match its row: ${vaultClaim}`,
        scopeId: chainKey,
        position: cp.chain_position,
      });
      continue;
    }

    // Only null/undefined means unsigned; "" must resolve in the registry and
    // fail as a missing key rather than silently skip the signature check.
    if (cp.signing_key_id == null) {
      // An unsigned checkpoint. Checked after the row and hash
      // cross-checks, as the Server orders it, so a truncated or diverged
      // chain is still reported under its own code.
      if (writtenWhileSigning(cp.created_at, signingSince)) {
        failures.push({
          code: 'CHECKPOINT_UNSIGNED',
          message: `${label} pos ${cp.chain_position}: checkpoint has no signing_key_id but was written ${cp.created_at}, at or after the earliest signing key activation ${signingSince}`,
          scopeId: chainKey,
          position: cp.chain_position,
        });
      }
    } else {
      const key = signingKeyFor(
        keys.registry,
        cp.signing_key_id,
        'CHECKPOINT_KEY_UNANCHORED',
        `${label} pos ${cp.chain_position}`,
        'checkpoint signing_key_id',
      );
      if ('code' in key) {
        failures.push({ ...key, scopeId: chainKey, position: cp.chain_position, signingKeyId: cp.signing_key_id });
        continue;
      }
      // Fail closed on ANY non-ok outcome. 'unsigned' (an all-zero signature
      // on a checkpoint that CLAIMS a signing key) is tampering, not benign:
      // the Server never writes a signing_key_id it did not sign with. An
      // unsupported key algorithm is an upgrade signal, never a pass.
      const failure = judgeSignedRow(key, verifyCoseSign1(envelopeBytes(cp.cose_sign1), key.spkiBase64), cp.created_at, 'Checkpoint', `${label} pos ${cp.chain_position}`, {
        invalid: 'CHECKPOINT_SIGNATURE_INVALID',
        notYetActive: 'CHECKPOINT_KEY_NOT_YET_ACTIVE',
        expired: 'CHECKPOINT_KEY_EXPIRED',
      });
      if (failure !== null) {
        failures.push({ ...failure, scopeId: chainKey, position: cp.chain_position, signingKeyId: cp.signing_key_id });
        continue;
      }
      // A checkpoint a classical key signed is held to the history seal
      // covering that key, as an entry is: at or below the sealed position.
      const standing = seals === null
        ? null
        : sealStanding(seals.holder.plan, cp.signing_key_id, batchChainKey(chainKey), seals.proofs, cp.chain_position, (at) => chain[at - 1]?.payload_hash, 'Checkpoint');
      if (standing?.state === 'unsealed') {
        seals?.unsealed(cp.signing_key_id, standing.detail);
      } else if (standing?.state === 'failed') {
        failures.push({
          code: standing.code,
          message: `${label} pos ${cp.chain_position}: ${standing.detail}`,
          scopeId: chainKey,
          position: cp.chain_position,
          signingKeyId: cp.signing_key_id,
        });
      }
    }
  }
  if (setAside.size === 0) return judged;

  const first = checkpoints[0];
  const chainKey = first ? checkpointChainKeyOf(first) : '';
  const label = chainLabel(chainKey);
  // The chain is judged
  // against the newest checkpoint not set aside, and a longer run above it
  // than a rotation leaves is rows planted under the leaked key.
  const newestFirst = [...checkpoints];
  byIntegerColumn(newestFirst, (cp) => cp.chain_position);
  newestFirst.reverse();
  const run = newestFirst.findIndex((cp) => !setAside.has(cp));
  const runLength = run === -1 ? newestFirst.length : run;
  if (runLength > ACCOUNTED_CHECKPOINT_RUN_CAP) {
    const last = newestFirst[ACCOUNTED_CHECKPOINT_RUN_CAP];
    failures.push({
      code: 'CHECKPOINT_ACCOUNTED_RUN_EXCEEDED',
      message: `${label}: ${runLength} checkpoints a distrustedKeys entry accounts for sit above the newest one it does not, more than the ${ACCOUNTED_CHECKPOINT_RUN_CAP} a walk reads`,
      scopeId: chainKey,
      position: last?.chain_position,
    });
    return judged;
  }
  // Nothing but set-aside checkpoints is left. The Server reports the same
  // for a record chain and the platform-ops chain.
  if (chain.length === 0 && setAside.size === checkpoints.length && !chainKey.startsWith('schema:')) {
    failures.push({
      code: 'CHECKPOINT_ACCOUNTED_ONLY',
      message: `${label}: the dump holds no entry for this chain, and its only checkpoints (${checkpoints.length}) are ones a distrustedKeys entry accounts for, so nothing vouches for the chain and nothing explains its absence`,
      scopeId: chainKey,
      position: 0,
    });
  }
  return judged;
}

/**
 * Walk every chain in `audit_vault`, verifying and releasing one chain group at
 * a time.
 *
 * Accepts any iterable, so it takes either a materialized array or the
 * `streamVaultEntries` generator. Given the generator, peak memory is one chain
 * group rather than the whole vault, which is what makes a multi-GB dump
 * verifiable at all.
 *
 * **Grouping relies on the dump's row order**, which the verifier assumes and does
 * not prove: dumps list rows ordered by record_id then chain_position, so a record's rows are contiguous and a chain is complete the
 * moment a different record_id appears. Schema-event chains (record_id IS NULL)
 * sort together at the end but interleave with each other, so they stay open
 * until EOF; that set is bounded by schema-registration volume, not by vault
 * size. A chain_key that reappears after its group was closed means the file is
 * not in producer order, and the walk refuses rather than verifying a partial
 * chain and reporting clean.
 */
/**
 * With a read time (`asOf`), a check that throws `TypeError` on a row signed
 * after it: the dump was read after that row was signed, so the time given is
 * not when it was read. The iat is the whole second, rounded down, so a read
 * in that same second still holds. Without one, null.
 */
function readTimeGuard(asOf: string | undefined): ((coseSign1: unknown, what: () => string) => void) | null {
  if (asOf === undefined) return null;
  const readMs = instantMs(asOf);
  return (coseSign1, what) => {
    const iat = decodeSignedClaim(envelopeBytes(coseSign1))?.iat;
    if (typeof iat !== 'number' || !Number.isFinite(iat) || iat * 1000 <= readMs) return;
    throw new TypeError(`verifyDump: asOf ${asOf} is earlier than ${what()}, signed at iat ${iat} (${isoOfIat(iat)}): the dump was read after that. Give the time the dump was read.`);
  };
}

/** A chain named inside a sentence: "record <uuid>" or "chain schema:<org>". */
const chainNoun = (chainKey: string): string => (chainKey.startsWith('schema:') ? `chain ${chainKey}` : `record ${chainKey}`);

const isoOfIat = (iat: number): string => {
  const ms = iat * 1000;
  return Math.abs(ms) <= 8.64e15 ? new Date(ms).toISOString() : String(iat);
};

export function verifyVaultChains(
  entries: Iterable<VaultEntryDump>,
  checkpoints: readonly VaultCheckpointDump[],
  keys: DumpKeyTrust,
  options: VaultChainOptions = {},
  batches: DumpBatches = new DumpBatches([], [], keys.registry),
  seals: DumpHistorySeals = new DumpHistorySeals([], [], keys.registry, keys.trust ?? null),
): VaultChainsReport {
  const failures = new FailureSink();
  const accounted = new CappedSink<AccountedEntry>();
  const accountedCheckpoints = new CappedSink<AccountedEntry>();
  const { registry: keyRegistry, signingSince } = keys;
  // Caller keys first, then the cert keys each clean chain signs. A chain can
  // only use keys harvested from chains closed before it; the producer sorts
  // the platform-ops chain (the all-zero record id) first, so on a dump in
  // producer order every record chain sees every cert key. Out of order, a
  // signature simply goes unchecked, never misjudged.
  const agentKeys = new Map<string, string>(
    options.agentKeys !== undefined ? buildAgentKeyRegistry(options.agentKeys) : [],
  );
  const federationKeys =
    options.federationKeys !== undefined ? buildFederationKeyRegistry(options.federationKeys) : undefined;
  let certKeysFromChain = 0;
  // Each input-gated check is reported `applied` once it ran on any chain, so
  // "not checked anywhere" never reads as "passed".
  const optionalChecks: Record<OptionalCheck, CheckApplicability> = {
    payload_binding: 'skipped_no_input',
    oidc_actor: 'skipped_no_input',
    actor_attribution: 'skipped_no_input',
    key_temporal: 'skipped_no_input',
    agent_signature: 'skipped_no_input',
    // With a walk, `not_checked` until an entry reaches the anchoring check.
    key_anchoring: keys.report.status === 'walked' ? 'not_checked' : 'skipped_no_input',
    federation_wire: 'skipped_no_input',
    // A dump carries no inlined evidence.
    evidence_binding: 'skipped_no_input',
    // `applied` once an entry is held to a seal or found unsealed: only on a
    // walk that reaches an ML-DSA key.
    history_seal: 'skipped_no_input',
  };
  const agentSignatures = { present: 0, verified: 0 };
  const federationWire = { present: 0, verified: 0, failed: 0, afterRetirement: 0 };
  let signedEntries = 0;
  let batchedEntries = 0;
  let pendingEntries = 0;
  let sealedEntries = 0;
  let unsealedEntries = 0;
  const unsealedKeys = new Map<string, string>();
  const unsealed = (keyId: string, detail: string): void => {
    if (!unsealedKeys.has(keyId)) unsealedKeys.set(keyId, detail);
  };

  const anchors = options.anchorDocuments !== undefined ? new DumpAnchors(options.anchorDocuments, options.asOf) : null;
  const readAfterSigned = readTimeGuard(options.asOf);
  for (const cp of checkpoints) readAfterSigned?.(cp.cose_sign1, () => `the checkpoint at position ${cp.chain_position} of ${chainNoun(checkpointChainKeyOf(cp))}`);
  const checkpointsByChain = new Map<string, VaultCheckpointDump[]>();
  for (const cp of checkpoints) {
    const key = checkpointChainKeyOf(cp);
    const list = checkpointsByChain.get(key);
    if (list) list.push(cp);
    else checkpointsByChain.set(key, [cp]);
  }

  const open = new Map<string, VaultEntryDump[]>();
  const closed = new Set<string>();
  let entryCount = 0;
  let chainCount = 0;
  let checkpointedChainCount = 0;

  const report = (recordCount: number): VaultChainsReport => ({
    // Includes per-record chains AND per-enterprise schema-event chains
    // (different shapes, same chain trust model). The `recordCount` name is
    // preserved for back-compat with the report consumer.
    recordCount,
    entryCount,
    checkpointCount: checkpoints.length,
    checkpointedChainCount,
    failures: failures.listed,
    failureCount: failures.count,
    failureCodes: [...failures.codes],
    uncomputableCount: failures.uncomputable,
    firstFailure: failures.first,
    firstRefutation: failures.firstRefutation,
    uncomputableAlgorithms: failures.uncomputable === 0 ? [] : uncomputableAlgorithms([
      ...agentKeys.values(),
      ...[...(federationKeys?.values() ?? [])].flatMap((list) => list.map((k) => k.publicKey)),
    ]),
    accounted: accounted.listed,
    accountedCount: accounted.count,
    accountedCheckpoints: accountedCheckpoints.listed,
    accountedCheckpointCount: accountedCheckpoints.count,
    optionalChecks,
    agentSignatures,
    federationWire,
    certKeysFromChain,
    signedEntries,
    batchedEntries,
    pendingEntries,
    batchHeadCount: batches.headCount,
    sealedEntries,
    unsealedEntries,
    unsealedKeys: [...unsealedKeys].map(([keyId, detail]) => ({ keyId, detail })),
    historySealCount: seals.sealCount,
    anchors: anchors?.report ?? null,
  });

  const closeChain = (chainKey: string): void => {
    const chain = open.get(chainKey);
    if (!chain) return;
    open.delete(chainKey);
    closed.add(chainKey);
    chainCount++;
    byIntegerColumn(chain, (r) => r.chain_position);
    const normalized = chain.map((e) => toNormalizedEntry(chainKey, e, batches));
    batches.release(chainKey);
    const historySealProofs = seals.proofsFor(chainKey);
    seals.release(chainKey);
    // `signingSince` is passed rather than left for the core to derive from
    // `keyRegistry`, so it is the same instant the checkpoint pass uses.
    const result = verifyChain(normalized, keyRegistry, {
      agentKeys,
      federationKeys,
      signingSince,
      allowAfterRetirement: options.allowAfterRetirement,
      batchHeads: batches.heads,
      batchPendingSince: batches.pendingSince,
      historySeals: seals.plan,
      historySealProofs,
    });
    for (const check of Object.keys(optionalChecks) as OptionalCheck[]) {
      if (result.optionalChecks[check] === 'applied') optionalChecks[check] = 'applied';
    }
    signedEntries += result.signatureCoverage.signed;
    batchedEntries += result.signatureCoverage.batched;
    pendingEntries += result.signatureCoverage.pending;
    sealedEntries += result.historySeal.sealed;
    unsealedEntries += result.historySeal.unsealed;
    for (const k of result.historySeal.unsealedKeys) unsealed(k.keyId, k.detail);
    agentSignatures.present += result.agentSignatures.present;
    agentSignatures.verified += result.agentSignatures.verified;
    federationWire.present += result.federationWire.present;
    federationWire.verified += result.federationWire.verified;
    federationWire.failed += result.federationWire.failed;
    federationWire.afterRetirement += result.federationWire.afterRetirement;
    const failuresBefore = failures.count;
    collectChainFailures(chainKey, result, failures);
    for (const a of result.accounted) accounted.push(a);
    anchors?.observeChain(chainKey, chain, result, checkpointsByChain.get(chainKey) ?? []);
    const sealContext = { holder: seals, proofs: historySealProofs, unsealed };
    if (verifyChainCheckpoints(chain, checkpointsByChain.get(chainKey) ?? [], keys, failures, accountedCheckpoints, sealContext).held) {
      checkpointedChainCount++;
    }
    checkpointsByChain.delete(chainKey);
    if (result.valid && failures.count === failuresBefore) {
      certKeysFromChain += harvestCertKeys(chain, result, agentKeys);
    }
  };

  const issuers = new IssuerContinuity();
  // The chain key of the previous row, the same key chains are opened under.
  let previousChainKey: string | undefined;

  for (const e of entries) {
    entryCount++;

    // Format gate: export format 2.0 carries the canonical COSE_Sign1 envelope
    // on every vault row. A row without one was written by a Server that
    // predates the envelope, or had the column removed; either way there is
    // nothing signed to verify, so fail closed rather than parse best-effort.
    // Stops the walk.
    if (!e.cose_sign1) {
      failures.push({
        code: 'UNSUPPORTED_FORMAT',
        message: `audit_vault row ${e.id} has no cose_sign1. Every vault row in export format 2.0 (RFC 8949 CDE) carries its COSE_Sign1 envelope, so this row was written by a Server that predates the envelope or had the column removed. Re-export from a current AGLedger instance.`,
        scopeId: e.record_id ?? undefined,
        position: e.chain_position,
      });
      return report(0);
    }

    const chainKey = chainKeyOf(e);
    readAfterSigned?.(e.cose_sign1, () => `entry ${e.id} (position ${e.chain_position} of ${chainNoun(chainKey)})`);
    issuers.observe(chainKey, e);
    if (previousChainKey !== undefined && chainKey !== previousChainKey) {
      closeChain(previousChainKey);
    }
    previousChainKey = chainKey;
    if (closed.has(chainKey)) {
      failures.push({
        code: 'UNSUPPORTED_FORMAT',
        message: `audit_vault is not in producer order: rows for chain ${chainKey} reappear after the chain was closed (row ${e.id}, position ${e.chain_position}). Chains must be contiguous, as emitted by the shipped dump tool; re-export rather than reordering the file.`,
        scopeId: e.record_id ?? undefined,
        position: e.chain_position,
      });
      return report(chainCount);
    }
    const chain = open.get(chainKey);
    if (chain) chain.push(e);
    else open.set(chainKey, [e]);
  }

  // Empty-vault fail-closed: a dump with zero vault entries must NOT verify
  // clean. (verifyChain returns CHAIN_EMPTY per chain group; this guards the
  // dump level where there are no groups to walk at all.)
  if (entryCount === 0) {
    failures.push({
      code: 'CHAIN_EMPTY',
      message: 'audit_vault contains zero entries, an empty or truncated vault. Refusing to report clean.',
    });
    return report(0);
  }

  for (const chainKey of open.keys()) {
    closeChain(chainKey);
  }

  // Anything left anchors a chain the dump does not contain at all. Reported
  // with the same code as a short chain, since both mean the anchor outlived
  // its rows.
  for (const orphaned of checkpointsByChain.values()) {
    verifyChainCheckpoints([], orphaned, keys, failures, accountedCheckpoints);
  }
  for (const finding of issuers.findings() ?? []) failures.push(finding);
  anchors?.finish(keyRegistry, (f) => failures.push(f));

  return report(chainCount);
}

function groupByOrg<T extends { org_id: string }>(rows: readonly T[]): Map<string, T[]> {
  const map = new Map<string, T[]>();
  for (const r of rows) {
    const list = map.get(r.org_id);
    if (list) list.push(r);
    else map.set(r.org_id, [r]);
  }
  return map;
}

function detectCheckpointForks(
  checkpoints: readonly OrgAdminReadsCheckpointDump[],
  setAside: ReadonlySet<OrgAdminReadsCheckpointDump>,
  failures: FailureSink,
): void {
  const byKey = new Map<string, OrgAdminReadsCheckpointDump>();
  for (const cp of checkpoints) {
    // A tree head set aside is not evidence, of a fork or of anything else.
    if (setAside.has(cp)) continue;
    const key = `${cp.org_id}:${cp.tree_size}`;
    const prior = byKey.get(key);
    if (prior && prior.root_hash !== cp.root_hash) {
      failures.push({
        code: 'TENANT_CHECKPOINT_FORK',
        message: `Org ${cp.org_id}: two checkpoints at tree_size ${cp.tree_size} carry different root_hash (${prior.id} vs ${cp.id}): Server fork or key compromise`,
        scopeId: cp.org_id,
        treeSize: cp.tree_size,
      });
    } else if (!prior) {
      byKey.set(key, cp);
    }
  }
}

/**
 * Grade one read-log leaf's signature the way the Server does, after its
 * index, hash and claim have been checked. Returns the failure, the key the
 * leaf is set aside under (`setAsideUnder`), or null when the leaf holds up.
 * `mustSign.signedBefore` is set by any leaf that names a real key, whatever
 * its own verdict, as the Server's walk does.
 */
function checkLeafSignature(
  orgId: string,
  leaf: OrgAdminReadDump,
  coseSign1Bytes: Buffer,
  registry: KeyRegistry,
  mustSign: { signedBefore: boolean; signingSince: string | null },
): Failure | { setAsideUnder: VerificationKey } | null {
  const at = `Org ${orgId} leaf ${leaf.leaf_index}`;
  const parts = decodeCoseSign1(coseSign1Bytes);
  const kid = parts ? extractKid(parts.protectedBstr) : null;
  if (kid === null) {
    return {
      code: 'TENANT_READ_SIGNATURE_INVALID',
      message: `${at}: cose_sign1 ${parts ? 'carries no kid' : 'does not decode as a COSE_Sign1 envelope'}, so no signature can be attributed to it`,
      scopeId: orgId,
      leafIndex: leaf.leaf_index,
    };
  }
  if (kid === UNSIGNED_KID) {
    // Unsigned is reduced coverage
    // only before the install began signing and before any signed leaf in
    // this org's log.
    let why: string | null = null;
    if (mustSign.signedBefore) {
      why = 'follows a signed leaf in the same org log';
    } else if (writtenWhileSigning(leaf.read_at, mustSign.signingSince)) {
      why = `was written ${leaf.read_at}, at or after the earliest signing key activation ${mustSign.signingSince}`;
    }
    return why === null
      ? null
      : {
          code: 'TENANT_READ_LEAF_UNSIGNED',
          message: `${at}: leaf is unsigned (kid ${UNSIGNED_KID}) but ${why}`,
          scopeId: orgId,
          leafIndex: leaf.leaf_index,
        };
  }
  mustSign.signedBefore = true;
  const under = setAsideUnder(registry, kid, leaf.read_at, leaf.cose_sign1);
  if (under !== null) return { setAsideUnder: under };
  const key = signingKeyFor(registry, kid, 'TENANT_READ_KEY_UNANCHORED', at, 'leaf kid');
  if ('code' in key) return { ...key, scopeId: orgId, leafIndex: leaf.leaf_index, signingKeyId: kid };
  // Fail closed on ANY non-ok outcome; an all-zero signature under a real kid
  // ('unsigned') is a wiped signature, as the Server grades it.
  const failure = judgeSignedRow(key, verifyCoseSign1(coseSign1Bytes, key.spkiBase64), leaf.read_at, 'Leaf', at, {
    invalid: 'TENANT_READ_SIGNATURE_INVALID',
    notYetActive: 'TENANT_READ_KEY_NOT_YET_ACTIVE',
    expired: 'TENANT_READ_KEY_EXPIRED',
  });
  return failure === null ? null : { ...failure, scopeId: orgId, leafIndex: leaf.leaf_index, signingKeyId: kid };
}

/**
 * Where a read-log row's `actor_oidc_iss` / `actor_oidc_sub` differ from the
 * person its leaf signs (`predicate.on_behalf_of.oidc`), say how; null when
 * they agree, or when the dump predates the columns. A leaf that signs no
 * person matches only a row whose columns are both null.
 */
function readerOidcDisagreement(leaf: OrgAdminReadDump): string | null {
  if (leaf.actor_oidc_iss === undefined && leaf.actor_oidc_sub === undefined) return null;
  const claim = decodeSignedClaim(envelopeBytes(leaf.cose_sign1));
  const onBehalfOf = claim?.predicate['on_behalf_of'];
  const signedOidc = onBehalfOf !== null && typeof onBehalfOf === 'object' && !Array.isArray(onBehalfOf)
    ? (onBehalfOf as Record<string, unknown>)['oidc']
    : undefined;
  const signed = signedOidc !== null && typeof signedOidc === 'object' && !Array.isArray(signedOidc)
    ? (signedOidc as Record<string, unknown>)
    : null;
  const signedIss = typeof signed?.['iss'] === 'string' ? signed['iss'] : null;
  const signedSub = typeof signed?.['sub'] === 'string' ? signed['sub'] : null;
  const rowIss = leaf.actor_oidc_iss ?? null;
  const rowSub = leaf.actor_oidc_sub ?? null;
  if (rowIss === signedIss && rowSub === signedSub) return null;
  return `row actor_oidc_iss/sub (${rowIss ?? 'null'}/${rowSub ?? 'null'}) is not the person the leaf signs as predicate.on_behalf_of.oidc (${signedIss ?? 'null'}/${signedSub ?? 'null'})`;
}

function verifyOneOrgAdminReadsLog(
  orgId: string,
  leaves: OrgAdminReadDump[],
  checkpoints: readonly OrgAdminReadsCheckpointDump[],
  keys: DumpKeyTrust,
  failures: FailureSink,
  setAsideHeads: ReadonlyMap<OrgAdminReadsCheckpointDump, VerificationKey>,
  accounted: CappedSink<AccountedReadLogEntry>,
): void {
  const { registry, signingSince } = keys;
  byIntegerColumn(leaves, (r) => r.leaf_index);
  const mustSign = { signedBefore: false, signingSince };

  // One finding per org, the first met in leaf order, then the walk stops
  // before the checkpoints: the Server reports the read log the same way.
  for (let i = 0; i < leaves.length; i++) {
    const leaf = leaves[i];
    if (!leaf) continue;
    if (leaf.leaf_index !== i) {
      failures.push({
        code: 'TENANT_READ_LEAF_INDEX_GAP',
        message: `Org ${orgId}: expected leaf_index ${i}, got ${leaf.leaf_index} (id ${leaf.id})`,
        scopeId: orgId,
        leafIndex: leaf.leaf_index,
      });
      return;
    }
    // leaf_hash is the RFC 9162 leaf hash of the envelope bytes.
    const coseSign1Bytes = envelopeBytes(leaf.cose_sign1);
    const recomputed = orgReadLeafHash(coseSign1Bytes);
    if (recomputed !== leaf.leaf_hash) {
      failures.push({
        code: 'TENANT_READ_LEAF_HASH_MISMATCH',
        message: `Org ${orgId} leaf ${leaf.leaf_index}: the RFC 9162 leaf hash of cose_sign1, sha256(0x00 || bytes), does not match stored leaf_hash`,
        scopeId: orgId,
        leafIndex: leaf.leaf_index,
      });
      return;
    }
    // The claim is what links each
    // leaf to the one before it and to the record it says was read.
    // The row's other columns say who read, under which filter and in which
    // context: each is signed in the leaf, so a row edited to name another
    // key, org or kind of read disagrees with its own envelope.
    const leafParts = decodeCoseSign1(coseSign1Bytes);
    const actor = leafParts === null ? null : extractActorClaim(leafParts.protectedBstr);
    const callerKeyId = typeof leaf.caller_key_id === 'string' ? leaf.caller_key_id.toLowerCase() : null;
    const leafClaim = claimDisagreement(leaf.cose_sign1, (c) => {
      const traces = isRecord(c.predicate['traces']) ? c.predicate['traces'] : {};
      return [
        ['position', c.position, i + 1],
        ['previous_hash', c.previousHash, i === 0 ? null : leaves[i - 1].leaf_hash],
        ['record_id', c.predicate['record_id'], leaf.record_id],
        ['subject digest', c.subjectSha256, uuidSubjectDigest(leaf.record_id)],
        ['read_context', traces['read_context'], leaf.read_context],
        ['filter_applied', traces['filter_applied'], leaf.filter_applied],
        ['export_batch_id', traces['export_batch_id'] ?? null, leaf.export_batch_id ?? null],
        ['reader_key_id', c.predicate['reader_key_id'], callerKeyId === null ? null : uuidSubjectDigest(callerKeyId)?.slice(0, 32) ?? null],
        ['actor key_id', actor?.key_id, callerKeyId],
        // An agent's leaf signs the agent as its owner, so its org is not in
        // the signed actor; any other reader's owner is the org the log is of.
        ...(actor?.role === 'agent'
          ? []
          : [['actor owner_id (the org)', actor?.owner_id, typeof leaf.org_id === 'string' ? leaf.org_id.toLowerCase() : leaf.org_id] as [string, unknown, unknown]]),
      ];
    }, { field: 'read_at', value: leaf.read_at });
    if (leafClaim !== null) {
      failures.push({
        code: 'TENANT_READ_CLAIM_MISMATCH',
        message: `Org ${orgId} leaf ${leaf.leaf_index}: leaf claim does not match its row: ${leafClaim}`,
        scopeId: orgId,
        leafIndex: leaf.leaf_index,
      });
      return;
    }
    const graded = checkLeafSignature(orgId, leaf, coseSign1Bytes, registry, mustSign);
    if (graded !== null && 'setAsideUnder' in graded) {
      accounted.push({
        code: ACCOUNTED_ENTRY_CODE,
        orgId,
        kind: 'leaf',
        at: leaf.leaf_index,
        keyId: graded.setAsideUnder.keyId,
        detail: setAsideDetail('Leaf', leaf.read_at, graded.setAsideUnder),
      });
    } else if (graded !== null) {
      failures.push(graded);
      return;
    }
    const oidc = readerOidcDisagreement(leaf);
    if (oidc !== null) {
      failures.push({
        code: 'TENANT_READ_OIDC_MISMATCH',
        message: `Org ${orgId} leaf ${leaf.leaf_index}: ${oidc}`,
        scopeId: orgId,
        leafIndex: leaf.leaf_index,
      });
      return;
    }
  }

  const leafHashes = leaves.map((l) => l.leaf_hash);

  for (const cp of checkpoints) {
    // Set aside before its leaf count, root or claim is read.
    const under = setAsideHeads.get(cp);
    if (under !== undefined) {
      accounted.push({
        code: ACCOUNTED_ENTRY_CODE,
        orgId,
        kind: 'checkpoint',
        at: cp.tree_size,
        keyId: under.keyId,
        detail: setAsideDetail('Tree head', cp.checkpoint_at, under),
      });
      continue;
    }
    if (!Number.isSafeInteger(cp.tree_size) || cp.tree_size > leafHashes.length) {
      failures.push({
        code: 'TENANT_CHECKPOINT_LEAF_COUNT_MISMATCH',
        message: `Org ${orgId}: checkpoint ${cp.id} signs tree_size ${cp.tree_size} but dump contains only ${leafHashes.length} leaves`,
        scopeId: orgId,
        treeSize: cp.tree_size,
      });
      continue;
    }
    // Every leaf hash has been recomputed above, so a null root cannot occur
    // here; it is compared, and fails, like any other wrong root.
    const root = orgReadMerkleRoot(leafHashes.slice(0, cp.tree_size));
    if (root !== cp.root_hash) {
      failures.push({
        code: 'TENANT_CHECKPOINT_ROOT_MISMATCH',
        message: `Org ${orgId}: checkpoint ${cp.id} root_hash ${String(cp.root_hash).slice(0, 16)} does not match the recomputed RFC 9162 root ${root?.slice(0, 16) ?? '(none)'}`,
        scopeId: orgId,
        treeSize: cp.tree_size,
      });
      continue;
    }

    // The claim signed in the tree head, held to the row: after the
    // leaf-count and root cross-checks and before anything about the key.
    const headClaim = claimDisagreement(cp.cose_sign1, (c) => [
      ['position', c.position, cp.tree_size],
      ['chain_tip_hash', c.predicate['chain_tip_hash'], `sha256:${cp.root_hash}`],
      ['count', c.predicate['count'], cp.tree_size],
      ['subject digest', c.subjectSha256, cp.root_hash],
      ['kid', c.kid, cp.signing_key_id ?? UNSIGNED_KID],
      // The tree head signs the log it is of as CWT `sub`: the org.
      ['sub (the log)', c.sub, cp.log_id],
      ['sub (the org)', c.sub, cp.org_id],
    ], { field: 'checkpoint_at', value: cp.checkpoint_at });
    if (headClaim !== null) {
      failures.push({
        code: 'TENANT_CHECKPOINT_CLAIM_MISMATCH',
        message: `Org ${orgId}: checkpoint ${cp.id} claim does not match its row: ${headClaim}`,
        scopeId: orgId,
        treeSize: cp.tree_size,
      });
      continue;
    }

    // Only null/undefined means unsigned; "" must resolve in the registry and
    // fail as a missing key rather than silently skip the signature check.
    if (cp.signing_key_id == null) {
      // An unsigned tree head, checked after
      // the leaf-count and root cross-checks as the Server orders it.
      if (writtenWhileSigning(cp.checkpoint_at, signingSince)) {
        failures.push({
          code: 'TENANT_CHECKPOINT_UNSIGNED',
          message: `Org ${orgId}: checkpoint ${cp.id} has no signing_key_id but was written ${cp.checkpoint_at}, at or after the earliest signing key activation ${signingSince}`,
          scopeId: orgId,
          treeSize: cp.tree_size,
        });
      }
    } else {
      const key = signingKeyFor(
        registry,
        cp.signing_key_id,
        'TENANT_CHECKPOINT_KEY_UNANCHORED',
        `Org ${orgId}: checkpoint ${cp.id}`,
        'signing_key_id',
      );
      if ('code' in key) {
        failures.push({ ...key, scopeId: orgId, treeSize: cp.tree_size, signingKeyId: cp.signing_key_id });
        continue;
      }
      // Fail closed on ANY non-ok outcome; see the vault-checkpoint site.
      const failure = judgeSignedRow(key, verifyCoseSign1(envelopeBytes(cp.cose_sign1), key.spkiBase64), cp.checkpoint_at, 'Tree head', `Org ${orgId}: checkpoint ${cp.id}`, {
        invalid: 'TENANT_CHECKPOINT_SIGNATURE_INVALID',
        notYetActive: 'TENANT_CHECKPOINT_KEY_NOT_YET_ACTIVE',
        expired: 'TENANT_CHECKPOINT_KEY_EXPIRED',
      });
      if (failure !== null) {
        failures.push({ ...failure, scopeId: orgId, treeSize: cp.tree_size, signingKeyId: cp.signing_key_id });
      }
    }
  }
}

export function verifyOrgAdminReadsChains(
  reads: readonly OrgAdminReadDump[],
  checkpoints: readonly OrgAdminReadsCheckpointDump[],
  keys: DumpKeyTrust,
): TenantAdminReadsReport {
  const failures = new FailureSink();
  const accounted = new CappedSink<AccountedReadLogEntry>();
  const leavesByOrg = groupByOrg(reads);
  const checkpointsByOrg = groupByOrg(checkpoints);

  const setAsideHeads = new Map<OrgAdminReadsCheckpointDump, VerificationKey>();
  for (const cp of checkpoints) {
    if (cp.signing_key_id == null) continue;
    const under = setAsideUnder(keys.registry, cp.signing_key_id, cp.checkpoint_at, cp.cose_sign1);
    if (under !== null) setAsideHeads.set(cp, under);
  }
  detectCheckpointForks(checkpoints, new Set(setAsideHeads.keys()), failures);

  // Walk every org that has either leaves OR checkpoints; a checkpoint for an
  // empty leaf set would otherwise slip through silently.
  const orgIds = new Set<string>([...leavesByOrg.keys(), ...checkpointsByOrg.keys()]);
  for (const orgId of orgIds) {
    verifyOneOrgAdminReadsLog(
      orgId,
      leavesByOrg.get(orgId) ?? [],
      checkpointsByOrg.get(orgId) ?? [],
      keys,
      failures,
      setAsideHeads,
      accounted,
    );
  }

  // Witness cosignatures are reported, not verified; the Server cannot verify
  // customer-chosen witness keys because their algorithm is untyped.
  const witnessCosignedCheckpoints = checkpoints
    .filter(
      (cp): cp is OrgAdminReadsCheckpointDump & { witness_key_id: string } =>
        cp.witness_signature !== null && cp.witness_key_id !== null,
    )
    .map((cp) => ({ checkpointId: cp.id, witnessKeyId: cp.witness_key_id }));

  return {
    orgCount: orgIds.size,
    leafCount: reads.length,
    checkpointCount: checkpoints.length,
    witnessCosignedCheckpoints,
    failures: failures.listed,
    failureCount: failures.count,
    failureCodes: [...failures.codes],
    uncomputableCount: failures.uncomputable,
    firstFailure: failures.first,
    firstRefutation: failures.firstRefutation,
    accounted: accounted.listed,
    accountedCount: accounted.count,
  };
}

/**
 * Combine the two halves and the key walk into the report shape, including
 * the verdict. Shared with the streaming directory entry point in
 * `verify-dir.ts`. A key-statement finding fails the dump like any other; with
 * no anchors and nothing failed the dump passes with the verdict `unanchored`.
 */
export function assembleReport(
  vault: VaultChainsReport,
  orgAdminReads: TenantAdminReadsReport,
  keys: DumpKeyTrust,
  passesUnpinned?: () => boolean,
  passesPinnedOn?: (trustAnchors: string[]) => boolean,
  passesIfComputed?: (statements: boolean) => VerifyReport,
  passesUnpinnedIfComputed?: () => boolean,
): VerifyReport {
  // Under a walk every key a vault signature verifies against is anchored, so
  // the signed entries are the anchored signatures; with none, the pin proves
  // nothing and a pass is not trusted. A pinned dump that fails only because
  // the pin reaches none of its keys, and passes without it, is `unanchored`,
  // and so is one whose classical pin predates the move to ML-DSA and that
  // passes with the keys it handed over to pinned beside it (see verdictOf).
  const keyTrust = settleKeyTrust(keys.report, vault.signedEntries);
  const failed = vault.failureCount > 0 || orgAdminReads.failureCount > 0 || keyTrust.findings.length > 0;
  const failureCodes = [...vault.failureCodes, ...orgAdminReads.failureCodes, ...keyTrust.findings.map((f) => f.code)];
  // Every signature check that could not be computed: the failures that say
  // so, and the key statements the walk could not check.
  const uncomputableCount = vault.uncomputableCount + orgAdminReads.uncomputableCount + (keys.trust?.statements.unverifiable ?? 0);
  const algorithms = uncomputableCount === 0 ? [] : mergeAlgorithms(
    uncomputableAlgorithms([...keys.registry.values()].map((k) => k.spkiBase64)),
    vault.uncomputableAlgorithms,
  );
  // A dump that would pass had the checks this host refused, under algorithms
  // this build supports, verified is `unverifiable`, ahead of every reading
  // below (see isUnverifiable; `passesIfComputed` is that rerun). Otherwise an
  // unsealed key rests on its classical signatures alone, which no ML-DSA key
  // vouches for: such a report is never `trusted`. A key lands in
  // `unsealedKeys` through an entry or a checkpoint it signed. A rerun inside
  // verifyAsIfHostComputed reads only `ok`, so it takes no verdict of its own.
  //
  // Under a pin this host computes, a key is trusted only through signatures
  // this host computed: that rerun assumes no key statement.
  const anchorKeys = [...keys.registry.values()].map((k) => k.spkiBase64);
  const computableAnchor = (): boolean => hasComputableAnchor(keys.anchors ?? [], anchorKeys);
  // The rerun's own report, when it ran: on a failed dump its first break is
  // one the host's refusals do not explain, by construction. A read log stops
  // at its first leaf this host could not check, so the break behind it is
  // reached only there.
  let rerun: VerifyReport | null = null;
  let pinUnmet = false;
  const capped: VerdictCap[] = (vault.anchors?.capped ?? []).map((detail) => ({ reason: 'read_time_not_given' as const, detail }));
  const uncappedVerdict: Verdict = isVerifyingAsIfHostComputed()
    ? (failed ? 'failed' : 'unanchored')
    : unverifiableVerdict(
      {
        valid: !failed,
        uncomputable: { count: uncomputableCount, algorithms },
        passesIfComputed: () => {
          rerun = passesIfComputed?.(!computableAnchor()) ?? null;
          if (rerun === null || rerun.ok) return rerun?.ok ?? false;
          // A pin that names no key here anchors nothing on any host. A dump
          // this host passes without it is `unanchored` by verdictOf below;
          // one that would pass without it only with the refused checks
          // verified is `unverifiable`, as it reads with no pin.
          pinUnmet = !computableAnchor() && pinReachesNoKey(rerun.keyTrust)
            && passesUnpinned !== undefined && !passesUnpinned()
            && (passesUnpinnedIfComputed?.() ?? false);
          return pinUnmet;
        },
      },
      () => sealedVerdict(verdictOf({ valid: !failed, keyTrust }, passesUnpinned, passesPinnedOn), { unsealed: vault.unsealedKeys.length }),
    );
  const verdict = capVerdict(uncappedVerdict, capped);
  const findingAsFailure = (f: KeyTrustReport['findings'][number]): Failure => ({
    code: f.code,
    message: f.detail,
    ...(f.keyId === null ? {} : { signingKeyId: f.keyId }),
  });
  // Key-statement findings are never could-not-compute: a statement this host
  // refused is unverifiable, not a finding.
  const firstFinding = keyTrust.findings[0];
  const rerunBreak = (): Failure | null => {
    const b = rerun?.brokenAt ?? null;
    return b !== null && b.code !== 'CHAIN_UNSUPPORTED_ALGORITHM' ? b : null;
  };
  const brokenAt = !failed
    ? null
    : verdict === 'failed'
      ? vault.firstRefutation ?? orgAdminReads.firstRefutation ?? (firstFinding === undefined ? null : findingAsFailure(firstFinding))
        ?? rerunBreak() ?? vault.firstFailure ?? orgAdminReads.firstFailure
      : vault.firstFailure ?? orgAdminReads.firstFailure ?? (keyTrust.findings[0] === undefined ? null : findingAsFailure(keyTrust.findings[0]));
  return {
    ok: !failed,
    verdict,
    brokenAt,
    capped,
    uncomputable: {
      count: uncomputableCount,
      algorithms,
      consequences: verdict === 'unverifiable' ? [...new Set(failureCodes.filter((c) => c !== 'CHAIN_UNSUPPORTED_ALGORITHM'))] : [],
      ...(verdict === 'unverifiable'
        ? computableAnchor()
          ? { assumed: 'data' as const }
          : { assumed: 'data-and-key-statements' as const, anchorAlgorithms: anchorAlgorithms(keys.anchors ?? [], anchorKeys), ...(pinUnmet ? { pinUnmet: true as const } : {}) }
        : {}),
    },
    keyTrust,
    vault,
    orgAdminReads,
  };
}

/** The two lists as one, each algorithm and cause once, in the order first met. */
function mergeAlgorithms(...lists: UncomputableAlgorithm[][]): UncomputableAlgorithm[] {
  const seen = new Map<string, UncomputableAlgorithm>();
  for (const a of lists.flat()) {
    const id = `${a.cause}:${a.algorithm ?? ''}`;
    if (!seen.has(id)) seen.set(id, a);
  }
  return [...seen.values()];
}

export function verifyDump(dump: Dump, options: VerifyDumpOptions = {}): VerifyReport {
  assertDumpOptions('verifyDump', options);
  const keys = walkDumpKeys(dump.signingKeys, dump.keyStatements, options);
  return assembleReport(
    verifyVaultChains(
      dump.vaultEntries,
      dump.vaultCheckpoints,
      keys,
      options,
      new DumpBatches(dump.batchHeads ?? [], dump.batchLeaves ?? [], keys.registry),
      new DumpHistorySeals(dump.historySeals ?? [], dump.historySealLeaves ?? [], keys.registry, keys.trust ?? null),
    ),
    verifyOrgAdminReadsChains(dump.orgAdminReads, dump.orgAdminReadsCheckpoints, keys),
    keys,
    () => verifyDump(dump, withoutPin(options)).ok,
    (trustAnchors) => verifyDump(dump, { ...options, trustAnchors }).ok,
    (statements) => verifyAsIfHostComputed(() => verifyDump(dump, options), { statements }),
    () => verifyAsIfHostComputed(() => verifyDump(dump, withoutPin(options)).ok),
  );
}

/** The same options with no key walk: what a pinned run is checked against when its pin reaches nothing. */
export function withoutPin(options: VerifyDumpOptions): VerifyDumpOptions {
  const { trustAnchors: _pinned, distrustedKeys: _distrusted, ...unpinned } = options;
  return unpinned;
}
