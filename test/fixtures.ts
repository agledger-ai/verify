/**
 * Build a self-consistent in-memory dump using a minimal local COSE_Sign1
 * producer. Returns a Dump that should pass verification cleanly. Adversarial
 * tests and the conformance generator mutate a clone of this baseline.
 *
 * The producer here mirrors the Server encoder: same protected header labels, same CWT layout, same
 * payload-as-in-toto-v1-Statement shape, same RFC 8949 §4.2.1 deterministic
 * encoding via cborg.rfc8949EncodeOptions.
 *
 * Inlined rather than imported to keep the verifier's load-bearing zero-Server-
 * dependency property: the offline auditor works even if the Server is
 * compromised, and these fixtures prove the verifier interoperates with a
 * conforming producer that isn't Server code.
 */
import { createPrivateKey, generateKeyPairSync, hash, randomBytes, sign as nodeSign } from 'node:crypto';
import { join } from 'node:path';
import { encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import type { Dump, SigningKeyDump } from '../src/types.js';

export interface KeyMaterial {
  privateKeyDerB64: string;
  publicKeyDerB64: string;
  keyId: string;
  /** ES384 for a P-384 key; Ed25519 when absent. */
  alg?: 'ES384';
  /** Sign with 64 random bytes instead of the key: a forged half. */
  opaque?: boolean;
  /** Sign with exactly these bytes: a forged half. */
  signature?: Uint8Array;
}

/** An ECDSA P-384 key, the algorithm a Server on a FIPS host signs with. */
export function generateEs384Key(): KeyMaterial {
  const pair = generateKeyPairSync('ec', {
    namedCurve: 'secp384r1',
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
    publicKeyEncoding: { type: 'spki', format: 'der' },
  });
  const publicKeyDerB64 = Buffer.from(pair.publicKey).toString('base64');
  return {
    privateKeyDerB64: Buffer.from(pair.privateKey).toString('base64'),
    publicKeyDerB64,
    keyId: hash('sha256', Buffer.from(publicKeyDerB64, 'base64'), 'hex').slice(0, 16),
    alg: 'ES384',
  };
}

export function generateKey(seedSuffix = ''): KeyMaterial {
  const pair = generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
    publicKeyEncoding: { type: 'spki', format: 'der' },
  });
  const privateKeyDerB64 = Buffer.from(pair.privateKey).toString('base64');
  const publicKeyDerB64 = Buffer.from(pair.publicKey).toString('base64');
  const keyId = hash('sha256', Buffer.from(publicKeyDerB64, 'base64'), 'hex').slice(0, 16) + seedSuffix;
  return { privateKeyDerB64, publicKeyDerB64, keyId };
}

const COSE_SIGN1_TAG_PREFIX = 0xd2;
const COSE_ALG_EDDSA = -8;
const IN_TOTO_CBOR_CTY = 'application/vnd.in-toto+cbor';
const IN_TOTO_STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
const AGLEDGER_LABEL_CHAIN = -65537;
const AGLEDGER_LABEL_ACTOR = -65539;

function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error(`bad hex length: ${hex.length}`);
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function uuidToBytes(uuid: string): Uint8Array {
  return hexToBytes(uuid.replaceAll('-', ''));
}

interface Actor {
  key_id: string;
  role: 'admin' | 'agent' | 'platform';
  owner_id: string;
}

interface CoseSign1Input {
  kind: 'record-state' | 'org-read' | 'vault-checkpoint';
  kidHex: string;
  iss: string;
  sub: string;
  iat: number;
  actor: Actor;
  chainPosition: number;
  previousHashHex: string | null;
  subject: Array<{ name?: string; digest: { sha256?: string } }>;
  predicate: Record<string, unknown>;
}

function buildProtectedHeader(input: CoseSign1Input): Map<number, unknown> {
  const cwt = new Map<number, unknown>();
  cwt.set(1, input.iss);
  cwt.set(2, input.sub);
  cwt.set(6, input.iat);
  const actorMap = new Map<number, unknown>();
  actorMap.set(1, uuidToBytes(input.actor.key_id));
  actorMap.set(2, input.actor.role);
  actorMap.set(3, uuidToBytes(input.actor.owner_id));
  cwt.set(AGLEDGER_LABEL_ACTOR, actorMap);

  const chain = new Map<number, unknown>();
  chain.set(1, input.chainPosition);
  chain.set(2, input.previousHashHex === null ? null : hexToBytes(input.previousHashHex));

  const ph = new Map<number, unknown>();
  ph.set(1, COSE_ALG_EDDSA);
  ph.set(3, IN_TOTO_CBOR_CTY);
  ph.set(4, hexToBytes(input.kidHex));
  ph.set(15, cwt);
  ph.set(AGLEDGER_LABEL_CHAIN, chain);
  return ph;
}

function buildPayload(input: CoseSign1Input): Record<string, unknown> {
  const subject = input.subject.map((d) => {
    const inner: Record<string, unknown> = {
      digest: Object.fromEntries(
        Object.entries(d.digest)
          .filter(([, v]) => typeof v === 'string')
          .map(([algo, hex]) => [algo, hexToBytes(hex as string)]),
      ),
    };
    if (d.name !== undefined) inner.name = d.name;
    return inner;
  });
  return {
    _type: IN_TOTO_STATEMENT_TYPE,
    predicate: input.predicate,
    predicateType: `https://agledger.ai/predicates/${input.kind}/v1`,
    subject,
  };
}

/** A signature over `input` under `key`, in the form its algorithm takes on COSE. */
function signBytes(key: KeyMaterial, input: Uint8Array): Uint8Array {
  if (key.signature !== undefined) return key.signature;
  if (key.opaque === true) return Uint8Array.from(randomBytes(64));
  const keyObj = createPrivateKey({
    key: Buffer.from(key.privateKeyDerB64, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  return key.alg === 'ES384'
    ? Uint8Array.from(nodeSign('sha384', input, { key: keyObj, dsaEncoding: 'ieee-p1363' }))
    : Uint8Array.from(nodeSign(null, input, keyObj));
}

const coseAlgOf = (key: KeyMaterial): number => (key.alg === 'ES384' ? -35 : COSE_ALG_EDDSA);

/** Build a tagged COSE_Sign1 envelope and return both bytes + sha256(envelope). */
export function buildCoseSign1(
  input: CoseSign1Input,
  key: KeyMaterial,
): { bytes: Uint8Array; base64: string; payloadHash: string } {
  const header = buildProtectedHeader(input);
  header.set(1, coseAlgOf(key));
  const protectedBstr = cborEncode(header, rfc8949EncodeOptions);
  const payloadBstr = cborEncode(buildPayload(input), rfc8949EncodeOptions);
  const sigStructure: unknown[] = ['Signature1', protectedBstr, new Uint8Array(0), payloadBstr];
  const toBeSigned = cborEncode(sigStructure, rfc8949EncodeOptions);
  const signature = signBytes(key, toBeSigned);
  const coseSign1: unknown[] = [protectedBstr, new Map(), payloadBstr, signature];
  const innerBytes = cborEncode(coseSign1, rfc8949EncodeOptions);
  const bytes = new Uint8Array(1 + innerBytes.length);
  bytes[0] = COSE_SIGN1_TAG_PREFIX;
  bytes.set(innerBytes, 1);
  return {
    bytes,
    base64: Buffer.from(bytes).toString('base64'),
    payloadHash: hash('sha256', bytes, 'hex'),
  };
}

const SHARED_ACTOR: Actor = {
  key_id: '11111111-1111-1111-1111-111111111111',
  role: 'agent',
  owner_id: '22222222-2222-2222-2222-222222222222',
};
const ISS = 'https://api.example.test';

function recordSubjectFor(recordId: string): Array<{ name: string; digest: { sha256: string } }> {
  return [{ name: 'record_id', digest: { sha256: hash('sha256', recordId, 'hex') } }];
}

/** The subject the Server signs on a checkpoint or read-log leaf: sha256 of the record UUID's 16 bytes. */
function uuidSubject(uuid: string): Array<{ name: string; digest: { sha256: string } }> {
  return [{ name: 'record_id', digest: { sha256: hash('sha256', uuidToBytes(uuid), 'hex') } }];
}

interface BuildVaultEntryArgs {
  recordId: string;
  position: number;
  previousHash: string | null;
  entryType: string;
  payload: Record<string, unknown>;
  key: KeyMaterial;
  createdAt?: string;
  /** When set, the signed predicate carries on_behalf_of.oidc and the row gets
   *  matching actor_oidc_* columns with actor_oidc_synthesized=true. */
  oidc?: { iss: string; sub: string };
  /** Extra members signed into predicate.on_behalf_of (e.g. a sealed cert and
   *  agent_signature). The row payload is left as given. */
  onBehalfOf?: Record<string, unknown>;
}

export function buildVaultEntry(args: BuildVaultEntryArgs): Dump['vaultEntries'][number] {
  const recordUuid = stableUuidFromString(args.recordId);
  const predicate: Record<string, unknown> = {
    record_id: recordUuid,
    entry_type: args.entryType,
    payload: args.payload,
  };
  if (args.oidc || args.onBehalfOf) {
    predicate['on_behalf_of'] = {
      ...(args.oidc ? { oidc: { iss: args.oidc.iss, sub: args.oidc.sub } } : {}),
      ...args.onBehalfOf,
    };
  }
  const envelope = buildCoseSign1(
    {
      kind: 'record-state',
      kidHex: args.key.keyId,
      iss: ISS,
      sub: recordUuid,
      iat: 1747574400 + args.position,
      actor: SHARED_ACTOR,
      chainPosition: args.position,
      previousHashHex: args.previousHash,
      subject: recordSubjectFor(args.recordId),
      predicate,
    },
    args.key,
  );
  const row: Dump['vaultEntries'][number] = {
    id: `entry-${args.recordId}-${args.position}`,
    // Match the Server's row shape: record_id is the UUID written into the
    // signed predicate, NOT the synthetic short-key the fixture uses for lookup.
    record_id: recordUuid,
    entry_type: args.entryType,
    payload: args.payload,
    payload_hash: envelope.payloadHash,
    previous_hash: args.previousHash,
    chain_position: args.position,
    cose_sign1: envelope.base64,
    signing_key_id: args.key.keyId,
    actor_key_id: SHARED_ACTOR.key_id,
    actor_role: SHARED_ACTOR.role,
    actor_owner_id: SHARED_ACTOR.owner_id,
    created_at: args.createdAt ?? '2026-02-01T00:00:00.000Z',
  };
  if (args.oidc) {
    row.actor_oidc_iss = args.oidc.iss;
    row.actor_oidc_sub = args.oidc.sub;
    row.actor_oidc_synthesized = true;
  }
  return row;
}

export function buildVaultCheckpoint(
  recordId: string,
  position: number,
  payloadHash: string,
  key: KeyMaterial,
  recordUuid: string = stableUuidFromString(recordId),
): Dump['vaultCheckpoints'][number] {
  const envelope = buildCoseSign1(
    {
      kind: 'vault-checkpoint',
      kidHex: key.keyId,
      iss: ISS,
      sub: recordUuid,
      iat: 1747574500,
      actor: SHARED_ACTOR,
      chainPosition: position,
      previousHashHex: null,
      subject: uuidSubject(recordUuid),
      predicate: {
        chain_tip_hash: `sha256:${payloadHash}`,
        range: { start: 1, end: position },
        count: position,
      },
    },
    key,
  );
  return {
    id: `cp-${recordId}-${position}`,
    record_id: recordUuid,
    chain_position: position,
    payload_hash: payloadHash,
    cose_sign1: envelope.base64,
    signing_key_id: key.keyId,
    created_at: '2026-02-01T06:00:00.000Z',
  };
}

interface BuildLeafArgs {
  orgId: string;
  leafIndex: number;
  key: KeyMaterial;
  callerKeyId?: string;
  recordId?: string;
  /** The previous leaf's leaf_hash in this org's log; null for leaf 0. */
  previousHash?: string | null;
  /** The reader the leaf signs. Default: the org's admin key, whose owner is the org. An agent's owner is the agent. */
  actor?: { role: string; ownerId: string };
  filterApplied?: string;
  readContext?: string;
  exportBatchId?: string | null;
}

/** The API key a fixture leaf is read with, unless a test names another. */
export const READER_KEY_ID = '0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a';

/** `count` leaves of one org's log, each linked to the one before by its signed previous_hash. */
export function buildOrgAdminReadLog(
  orgId: string,
  count: number,
  key: KeyMaterial,
  recordIdOf: (i: number) => string = (i) => `record-${i}`,
): Array<Dump['orgAdminReads'][number]> {
  const out: Array<Dump['orgAdminReads'][number]> = [];
  for (let i = 0; i < count; i++) {
    out.push(buildOrgAdminRead({ orgId, leafIndex: i, key, recordId: recordIdOf(i), previousHash: out[i - 1]?.leaf_hash ?? null }));
  }
  return out;
}

export function buildOrgAdminRead(args: BuildLeafArgs): Dump['orgAdminReads'][number] {
  const id = `oar-${args.orgId}-${args.leafIndex}`;
  const recordId = args.recordId ?? `record-${args.leafIndex}`;
  const recordUuid = stableUuidFromString(recordId);
  // What a Server signs into a leaf: the reader's key as the actor and as a
  // digest in the predicate, and the filter and context of the read as traces.
  const callerKeyId = args.callerKeyId ?? READER_KEY_ID;
  const filterApplied = args.filterApplied ?? 'org-admin';
  const readContext = args.readContext ?? 'interactive:audit-export';
  const exportBatchId = args.exportBatchId ?? null;
  const envelope = buildCoseSign1(
    {
      kind: 'org-read',
      kidHex: args.key.keyId,
      iss: ISS,
      sub: recordUuid,
      iat: 1747574000 + args.leafIndex,
      actor: { key_id: callerKeyId, role: args.actor?.role ?? 'admin', owner_id: args.actor?.ownerId ?? args.orgId },
      chainPosition: args.leafIndex + 1,
      previousHashHex: args.previousHash ?? null,
      subject: uuidSubject(recordUuid),
      predicate: {
        traces: { read_context: readContext, filter_applied: filterApplied, ...(exportBatchId !== null ? { export_batch_id: exportBatchId } : {}) },
        record_id: recordUuid,
        reader_key_id: hash('sha256', uuidToBytes(callerKeyId), 'hex').slice(0, 32),
        signed_checkpoint_ref: null,
      },
    },
    args.key,
  );
  return {
    id,
    org_id: args.orgId,
    caller_key_id: callerKeyId,
    record_id: recordUuid,
    filter_applied: filterApplied,
    read_context: readContext,
    export_batch_id: exportBatchId,
    read_at: new Date(2026, 3, 25, 12, 0, args.leafIndex).toISOString(),
    leaf_index: args.leafIndex,
    leaf_hash: rfc9162LeafHash(envelope.bytes),
    cose_sign1: envelope.base64,
  };
}

/** RFC 9162 §2.1 leaf hash, hex(sha256(0x00 || bytes)), written out here rather than taken from verify-core. */
export function rfc9162LeafHash(bytes: Uint8Array): string {
  return hash('sha256', Buffer.concat([Buffer.from([0]), bytes]), 'hex');
}

/** RFC 9162 §2.1.1 Merkle Tree Hash over hex leaf hashes: node = sha256(0x01 || L || R), split at the largest power of two below n. */
export function merkleRootLocal(leaves: readonly string[]): string {
  if (leaves.length === 0) return hash('sha256', '', 'hex');
  const root = (lo: number, hi: number): Buffer => {
    if (hi - lo === 1) return Buffer.from(leaves[lo] ?? '', 'hex');
    let k = 1;
    while (k * 2 < hi - lo) k *= 2;
    return Buffer.from(hash('sha256', Buffer.concat([Buffer.from([1]), root(lo, lo + k), root(lo + k, hi)]), 'hex'), 'hex');
  };
  return root(0, leaves.length).toString('hex');
}

export function buildOrgAdminReadsCheckpoint(
  orgId: string,
  leaves: ReadonlyArray<Dump['orgAdminReads'][number]>,
  key: KeyMaterial,
  treeSize?: number,
): Dump['orgAdminReadsCheckpoints'][number] {
  const size = treeSize ?? leaves.length;
  const slice = leaves.slice(0, size).map((l) => l.leaf_hash);
  const rootHash = merkleRootLocal(slice);
  const envelope = buildCoseSign1(
    {
      kind: 'vault-checkpoint',
      kidHex: key.keyId,
      iss: ISS,
      sub: orgId,
      iat: 1747574999,
      actor: SHARED_ACTOR,
      chainPosition: size,
      previousHashHex: null,
      subject: [{ name: 'root', digest: { sha256: rootHash } }],
      predicate: {
        chain_tip_hash: `sha256:${rootHash}`,
        range: { start: 0, end: size },
        count: size,
      },
    },
    key,
  );
  return {
    id: `oar-cp-${orgId}-${size}`,
    org_id: orgId,
    tree_size: size,
    root_hash: rootHash,
    checkpoint_at: new Date(2026, 3, 25, 18, 0, 0).toISOString(),
    log_id: orgId,
    cose_sign1: envelope.base64,
    signing_key_id: key.keyId,
    witness_signature: null,
    witness_key_id: null,
    witness_cosigned_at: null,
  };
}

export interface HappyDumpResult {
  dump: Dump;
  key: KeyMaterial;
}

/**
 * Two records of three entries each, plus a checkpoint on the second record at
 * position 3. Two orgs in org_admin_reads, one with three leaves and a signed
 * checkpoint, one with no checkpoint yet (matches a fresh org where the 6h
 * sweep hasn't fired).
 */
export function buildHappyDump(key: KeyMaterial = generateKey()): HappyDumpResult {
  const signingKey: SigningKeyDump = {
    key_id: key.keyId,
    public_key: key.publicKeyDerB64,
    algorithm: key.alg ?? 'Ed25519',
    status: 'active',
    activated_at: new Date(2026, 0, 1).toISOString(),
    retired_at: null,
    retired_by: null,
  };

  const m1 = 'record-aaaa';
  const m2 = 'record-bbbb';
  const m1e1 = buildVaultEntry({ recordId: m1, position: 1, previousHash: null, entryType: 'RECORD_CREATED', payload: { kind: 'create', m: m1 }, key });
  const m1e2 = buildVaultEntry({ recordId: m1, position: 2, previousHash: m1e1.payload_hash, entryType: 'RECORD_STATE_CHANGE', payload: { kind: 'transition', m: m1, n: 2 }, key });
  const m1e3 = buildVaultEntry({ recordId: m1, position: 3, previousHash: m1e2.payload_hash, entryType: 'RECORD_STATE_CHANGE', payload: { kind: 'transition', m: m1, n: 3 }, key });
  const m2e1 = buildVaultEntry({ recordId: m2, position: 1, previousHash: null, entryType: 'RECORD_CREATED', payload: { kind: 'create', m: m2 }, key });
  const m2e2 = buildVaultEntry({ recordId: m2, position: 2, previousHash: m2e1.payload_hash, entryType: 'RECORD_STATE_CHANGE', payload: { kind: 'transition', m: m2, n: 2 }, key });
  const m2e3 = buildVaultEntry({ recordId: m2, position: 3, previousHash: m2e2.payload_hash, entryType: 'RECORD_STATE_CHANGE', payload: { kind: 'transition', m: m2, n: 3 }, key });

  const cp = buildVaultCheckpoint(m2, 3, m2e3.payload_hash, key);

  const ent1 = '0e000000-0000-4000-8000-000000000001';
  const ent2 = '0e000000-0000-4000-8000-000000000002';
  const leaves1 = buildOrgAdminReadLog(ent1, 3, key);
  const tarCp1 = buildOrgAdminReadsCheckpoint(ent1, leaves1, key, 3);
  const leaves2 = [buildOrgAdminRead({ orgId: ent2, leafIndex: 0, key })];

  return {
    key,
    dump: {
      vaultEntries: [m1e1, m1e2, m1e3, m2e1, m2e2, m2e3],
      vaultCheckpoints: [cp],
      signingKeys: [signingKey],
      keyStatements: [],
      orgAdminReads: [...leaves1, ...leaves2],
      orgAdminReadsCheckpoints: [tarCp1],
    },
  };
}

/** Build a SigningKeyDump from key material, with an optional temporal window. */
export function signingKeyDump(
  key: KeyMaterial,
  window?: { activatedAt?: string; retiredAt?: string | null; status?: 'active' | 'retired' },
): SigningKeyDump {
  return {
    key_id: key.keyId,
    public_key: key.publicKeyDerB64,
    algorithm: key.alg ?? 'Ed25519',
    status: window?.status ?? 'active',
    activated_at: window?.activatedAt ?? new Date(2026, 0, 1).toISOString(),
    retired_at: window?.retiredAt ?? null,
    retired_by: null,
  };
}

/** Deep clone a dump so mutations don't bleed across cases. */
export function cloneDump(dump: Dump): Dump {
  return JSON.parse(JSON.stringify(dump)) as Dump;
}

/**
 * Stable UUID derived from an arbitrary string, needed because record_id in
 * the in-toto subject digest and the predicate must be UUID-shaped. We don't
 * lean on randomUUID() because the same string must yield the same UUID across
 * builders (entry vs. checkpoint subject).
 */
export function stableUuidFromString(s: string): string {
  const h = hash('sha256', s, 'hex').slice(0, 32);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

/** The `--trust-anchor` pin of a key: sha256 of its SPKI DER. */
export function pinOf(key: KeyMaterial): string {
  return `sha256:${hash('sha256', Buffer.from(key.publicKeyDerB64, 'base64'), 'hex')}`;
}

/**
 * The live fixtures: unmodified output of a scratch AGLedger API 2.0.0
 * instance (see the header of agent-keys.test.ts), and the pin of its vault
 * key.
 */
export const LIVE_DIR = join(import.meta.dirname, 'fixtures', 'live-2.0.0');
export const LIVE_PIN = 'sha256:71f2bd9dca75d7b090b3a748d1f91de8bd5f88810162dbdcab6f83752c4f8d51';

const KEY_STATEMENT_CTY = 'application/vnd.agledger.key-statement+cbor';

/**
 * One row of vault_key_statements.ndjson: a genesis, succession or closure for
 * `subject`, signed by `signers` in order, as a conforming Server writes it.
 * Instants are microsecond RFC 3339; the row's write time is `createdAt`.
 */
export function buildKeyStatement(
  kind: 'genesis' | 'succession' | 'closure',
  subject: KeyMaterial,
  opts: {
    signers: KeyMaterial[];
    endorser?: KeyMaterial;
    activatedAt: string;
    retiredAt?: string;
    forced?: boolean;
    createdAt: string;
  },
): Dump['keyStatements'][number] {
  const digestOf = (k: KeyMaterial): string => hash('sha256', Buffer.from(k.publicKeyDerB64, 'base64'), 'hex');
  const subjectMap: Record<string, unknown> = {
    kid: subject.keyId,
    spkiSha256: digestOf(subject),
    alg: subject.alg ?? 'Ed25519',
    spki: Uint8Array.from(Buffer.from(subject.publicKeyDerB64, 'base64')),
    activatedAt: opts.activatedAt,
  };
  if (opts.retiredAt !== undefined) subjectMap['retiredAt'] = opts.retiredAt;
  const payload: Record<string, unknown> = {
    typ: kind,
    iss: 'https://ledger.example',
    subject: subjectMap,
    iat: Math.floor(Date.parse(opts.createdAt) / 1000),
  };
  if (opts.endorser) payload['endorser'] = { kid: opts.endorser.keyId, spkiSha256: digestOf(opts.endorser) };
  if (kind === 'closure') payload['forced'] = opts.forced ?? false;
  const payloadBstr = cborEncode(payload, rfc8949EncodeOptions);
  const statement = opts.signers.map((k) => {
    const protectedBstr = cborEncode(
      new Map<number, unknown>([[1, coseAlgOf(k)], [3, KEY_STATEMENT_CTY], [4, hexToBytes(k.keyId)]]),
      rfc8949EncodeOptions,
    );
    const signature = signBytes(k, cborEncode(['Signature1', protectedBstr, new Uint8Array(0), payloadBstr], rfc8949EncodeOptions));
    const inner = cborEncode([protectedBstr, new Map(), payloadBstr, signature], rfc8949EncodeOptions);
    return Buffer.concat([Buffer.from([COSE_SIGN1_TAG_PREFIX]), Buffer.from(inner)]).toString('base64');
  });
  return {
    id: `ks-${kind}-${subject.keyId}-${opts.createdAt}`,
    kind,
    subject_key_id: subject.keyId,
    endorser_key_id: opts.endorser?.keyId ?? null,
    statement,
    created_at: `${opts.createdAt.slice(0, 23)}Z`,
  };
}

/**
 * The same as a dump: an Ed25519 key handed over to an ES384 key, which signs
 * every row; and the dump rewritten under an attacker's ES384 key, with a key
 * row for it and a forged succession whose Ed25519 half is random bytes.
 */
export function es384Dump(forged: boolean | Uint8Array | 'wrong') {
  const k1 = generateKey();
  const k2 = generateEs384Key();
  const attacker = generateEs384Key();
  const { dump } = buildHappyDump(forged ? attacker : k2);
  dump.signingKeys = [
    signingKeyDump(k1, { activatedAt: '2026-01-01T00:00:00.000Z', retiredAt: '2026-01-15T00:00:00.000Z', status: 'retired' }),
    signingKeyDump(k2, { activatedAt: '2026-01-15T00:00:00.000Z' }),
    ...(forged ? [signingKeyDump(attacker, { activatedAt: '2026-01-15T00:00:00.000Z' })] : []),
  ];
  dump.keyStatements = [
    buildKeyStatement('genesis', k1, { signers: [k1], activatedAt: '2026-01-01T00:00:00.000000Z', createdAt: '2026-01-01T00:00:00.000000Z' }),
    buildKeyStatement('succession', k2, { endorser: k1, signers: [k1, k2], activatedAt: '2026-01-15T00:00:00.000000Z', createdAt: '2026-01-15T00:00:00.000000Z' }),
    buildKeyStatement('closure', k1, { endorser: k2, signers: [k2], activatedAt: '2026-01-01T00:00:00.000000Z', retiredAt: '2026-01-15T00:00:00.000000Z', createdAt: '2026-01-15T00:00:01.000000Z' }),
  ];
  if (forged === true) {
    const forger = { ...k1, opaque: true };
    dump.keyStatements.push(buildKeyStatement('succession', attacker, { endorser: forger, signers: [forger, attacker], activatedAt: '2026-01-15T00:00:00.000000Z', createdAt: '2026-01-15T00:00:02.000000Z' }));
  } else if (forged !== false) {
    // The attacker key admitted by the pinned key, the pinned half garbage:
    // another key's valid signature under the pinned kid, or the bytes given.
    const pinned = forged === 'wrong' ? { ...attacker, keyId: k2.keyId } : { ...k2, signature: forged };
    dump.keyStatements.push(buildKeyStatement('succession', attacker, { endorser: pinned, signers: [pinned, attacker], activatedAt: '2026-01-15T00:00:00.000000Z', createdAt: '2026-01-15T00:00:02.000000Z' }));
  }
  return { dump, k1, k2 };
}

/**
 * The history a Server that moved off Ed25519 keeps: every row signed under
 * the last Ed25519 key, which an ES384 key succeeded. With `keys: 2`, a first
 * Ed25519 key admitted that one.
 */
export function ed25519HistoryDump(keys: 1 | 2 = 1, opts: { closedAt?: string } = {}) {
  const ed1 = generateKey();
  const ed2 = keys === 2 ? generateKey() : ed1;
  const es384 = generateEs384Key();
  const { dump } = buildHappyDump(ed2);
  const T = (d: string) => `2026-01-${d}T00:00:00.000000Z`;
  dump.signingKeys = [
    signingKeyDump(ed1, { activatedAt: '2026-01-01T00:00:00.000Z' }),
    ...(keys === 2 ? [signingKeyDump(ed2, { activatedAt: '2026-01-10T00:00:00.000Z' })] : []),
    signingKeyDump(es384, { activatedAt: '2026-03-01T00:00:00.000Z' }),
  ];
  dump.keyStatements = [
    buildKeyStatement('genesis', ed1, { signers: [ed1], activatedAt: T('01'), createdAt: T('01') }),
    ...(keys === 2 ? [buildKeyStatement('succession', ed2, { endorser: ed1, signers: [ed1, ed2], activatedAt: T('10'), createdAt: T('10') })] : []),
    buildKeyStatement('succession', es384, { endorser: ed2, signers: [ed2, es384], activatedAt: '2026-03-01T00:00:00.000000Z', createdAt: '2026-03-01T00:00:00.000000Z' }),
  ];
  if (opts.closedAt !== undefined) {
    // The closure the ES384 key signs for the Ed25519 key it took over from,
    // and the listed window that carries it.
    dump.keyStatements.push(buildKeyStatement('closure', ed2, { endorser: es384, signers: [es384], activatedAt: keys === 2 ? T('10') : T('01'), retiredAt: opts.closedAt, createdAt: opts.closedAt }));
    const row = dump.signingKeys.find((k) => k.key_id === ed2.keyId)!;
    row.retired_at = `${opts.closedAt.slice(0, 23)}Z`;
    row.status = 'retired';
  }
  return { dump, ed1, ed2, es384 };
}

/**
 * The FIPS route as a dump: the Ed25519 history, closed by the ES384 key at
 * 2026-06-01, and rows made of it without the Server's keys. The last row of
 * the first record carries no checkpoint, so only its own checks move.
 */
export function fipsRouteDumpRows(): { pins: { es: string; ed: string }; genuine: Dump; rows: Record<string, Dump> } {
  const h = ed25519HistoryDump(1, { closedAt: '2026-06-01T00:00:00.000000Z' });
  const withSignature = (signature: Uint8Array): Dump => {
    const dump = cloneDump(h.dump);
    const row = dump.vaultEntries[2]!;
    const raw = Buffer.from(row.cose_sign1, 'base64');
    // The envelope ends in the 64-byte Ed25519 signature, a byte string headed 0x58 0x40.
    const head = signature.length < 24 ? [0x40 + signature.length] : [0x58, signature.length];
    const envelope = Buffer.concat([raw.subarray(0, -66), Buffer.from(head), signature]);
    row.cose_sign1 = envelope.toString('base64');
    row.payload_hash = hash('sha256', envelope, 'hex');
    return dump;
  };
  const appended = (createdAt: string): Dump => {
    const dump = cloneDump(h.dump);
    const prev = dump.vaultEntries[2]!;
    dump.vaultEntries.splice(3, 0, buildVaultEntry({ recordId: 'record-aaaa', position: 4, previousHash: prev.payload_hash, entryType: 'RECORD_STATE_CHANGE', payload: { kind: 'transition', m: 'record-aaaa', n: 4 }, key: { ...h.ed1, opaque: true }, createdAt }));
    return dump;
  };
  return {
    pins: { es: pinOf(h.es384), ed: pinOf(h.ed1) },
    genuine: h.dump,
    rows: {
      'last row, all-zero signature': withSignature(new Uint8Array(64)),
      'last row, 63-byte signature': withSignature(new Uint8Array(63).fill(7)),
      'last row, 65-byte signature': withSignature(new Uint8Array(65).fill(7)),
      'last row, empty signature': withSignature(new Uint8Array(0)),
      'row appended after the Ed25519 key retired': appended('2026-06-05T00:00:00.000Z'),
      'row appended inside the window, garbage signature': appended('2026-02-02T00:00:00.000Z'),
      'read-log leaf written after the Ed25519 key retired': (() => {
        const dump = cloneDump(h.dump);
        dump.orgAdminReads.at(-1)!.read_at = '2026-06-05T00:00:00.000Z';
        return dump;
      })(),
    },
  };
}

