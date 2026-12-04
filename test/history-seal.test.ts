import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import { batchChainKey } from '../src/batches.js';
import { runCli } from '../src/cli.js';
import { pinPredatesDetail } from '@agledger/verify-core';
import { verifyDump } from '../src/dump-verifier.js';
import type { HistorySealDump, HistorySealLeafDump } from '../src/history-seals.js';
import type { Dump, FailureCode, VerifyReport } from '../src/types.js';
import { verifyDumpStreaming } from '../src/verify-dir.js';
import { buildCoseSign1, buildVaultCheckpoint, buildVaultEntry, generateKey, stableUuidFromString, type KeyMaterial } from './fixtures.js';

/**
 * The history seal in a dump, built here from the format rather than with the
 * code under test: an Ed25519 vault key signs every entry, an ML-DSA-87 key
 * succeeds it and then retires it, and the retirement writes a closure that
 * names one seal and the seal that names the closure back. The seal is an RFC
 * 9162 root over one 56-byte leaf per chain (chain key uuid, tip position
 * u64be, tip entry hash), signed by the ML-DSA key.
 */

const sha256 = (...parts: Uint8Array[]): Buffer => {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
};
function merkleRoot(leaves: readonly Uint8Array[]): Buffer {
  if (leaves.length === 0) return sha256();
  if (leaves.length === 1) return sha256(Uint8Array.of(0), leaves[0]!);
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return sha256(Uint8Array.of(1), merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}
function merklePath(leaves: readonly Uint8Array[], m: number): Buffer[] {
  if (leaves.length === 1) return [];
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return m < k
    ? [...merklePath(leaves.slice(0, k), m), merkleRoot(leaves.slice(k))]
    : [...merklePath(leaves.slice(k), m - k), merkleRoot(leaves.slice(0, k))];
}
function leafBytes(chainKey: string, position: number, entryHash: string): Uint8Array {
  const out = Buffer.alloc(56);
  Buffer.from(chainKey.replaceAll('-', ''), 'hex').copy(out, 0);
  out.writeBigUInt64BE(BigInt(position), 16);
  Buffer.from(entryHash, 'hex').copy(out, 24);
  return out;
}

const STATEMENT_CTY = 'application/vnd.agledger.key-statement+cbor';
const SEAL_CTY = 'application/vnd.agledger.history-seal+cbor';
const LEAF_FORMAT = 'chain-key-uuid16.position-u64be.entry-sha256';
const ISS = 'https://ledger.example';
const PLATFORM = '00000000-0000-0000-0000-000000000000';
const SCHEMA = 'schema:org-1';

const T0 = '2026-01-01T00:00:00.000000Z';
const SUCCEEDED = '2026-05-01T00:00:00.000000Z';
const RETIRED = '2026-05-02T00:00:00.000000Z';
const ms = (instant: string): string => `${instant.slice(0, 23)}Z`;

interface TestKey {
  kid: string;
  publicKey: string;
  privateKey: string;
  digest: string;
  alg: 'Ed25519' | 'ML-DSA-87';
}
const COSE_ALG = { Ed25519: -8, 'ML-DSA-87': -50 } as const;

function fromMaterial(k: KeyMaterial): TestKey {
  return { kid: k.keyId, publicKey: k.publicKeyDerB64, privateKey: k.privateKeyDerB64, digest: sha256(Buffer.from(k.publicKeyDerB64, 'base64')).toString('hex'), alg: 'Ed25519' };
}
function makePq(): TestKey {
  const pair = generateKeyPairSync('ml-dsa-87');
  const publicKey = pair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const privateKey = pair.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
  const digest = sha256(Buffer.from(publicKey, 'base64')).toString('hex');
  return { kid: digest.slice(0, 16), publicKey, privateKey, digest, alg: 'ML-DSA-87' };
}

function signSign1(payload: Uint8Array, k: TestKey, cty: string): string {
  const protectedBstr = cborEncode(new Map<number, unknown>([[1, COSE_ALG[k.alg]], [3, cty], [4, Uint8Array.from(Buffer.from(k.kid, 'hex'))]]), rfc8949EncodeOptions);
  const toBeSigned = cborEncode(['Signature1', protectedBstr, new Uint8Array(0), payload], rfc8949EncodeOptions);
  const signature = sign(null, toBeSigned, { key: Buffer.from(k.privateKey, 'base64'), format: 'der', type: 'pkcs8' });
  const inner = cborEncode([protectedBstr, new Map(), payload, Uint8Array.from(signature)], rfc8949EncodeOptions);
  return Buffer.concat([Buffer.from([0xd2]), Buffer.from(inner)]).toString('base64');
}

/** One vault_key_statements row, its payload signed by each of `signers`. Returns the payload digest a seal names. */
function keyStatement(
  kind: 'genesis' | 'succession' | 'closure',
  subject: TestKey,
  opts: { signers: TestKey[]; endorser?: TestKey; activatedAt: string; retiredAt?: string; createdAt: string; history?: unknown },
): { row: Dump['keyStatements'][number]; digest: string } {
  const subjectMap: Record<string, unknown> = {
    kid: subject.kid,
    spkiSha256: subject.digest,
    alg: subject.alg,
    spki: Uint8Array.from(Buffer.from(subject.publicKey, 'base64')),
    activatedAt: opts.activatedAt,
  };
  if (opts.retiredAt !== undefined) subjectMap['retiredAt'] = opts.retiredAt;
  const payload: Record<string, unknown> = { typ: kind, iss: ISS, subject: subjectMap, iat: Math.floor(Date.parse(opts.createdAt) / 1000) };
  if (opts.endorser) payload['endorser'] = { kid: opts.endorser.kid, spkiSha256: opts.endorser.digest };
  if (kind === 'closure') payload['forced'] = false;
  if (opts.history !== undefined) payload['history'] = opts.history;
  const bytes = cborEncode(payload, rfc8949EncodeOptions);
  return {
    row: {
      id: randomUUID(),
      kind,
      subject_key_id: subject.kid,
      endorser_key_id: opts.endorser?.kid ?? null,
      statement: opts.signers.map((k) => signSign1(bytes, k, STATEMENT_CTY)),
      created_at: ms(opts.createdAt),
    },
    digest: sha256(bytes).toString('hex'),
  };
}

/** `count` entries of the platform-ops chain (the all-zero record id), signed by `key`. */
function platformChain(count: number, key: KeyMaterial): Dump['vaultEntries'] {
  const out: Dump['vaultEntries'] = [];
  for (let position = 1; position <= count; position++) {
    const previousHash = out[position - 2]?.payload_hash ?? null;
    const payload = { n: position };
    const envelope = buildCoseSign1({
      kind: 'record-state',
      kidHex: key.keyId,
      iss: 'https://api.example.test',
      sub: PLATFORM,
      iat: 1767225600 + position,
      actor: { key_id: '11111111-1111-1111-1111-111111111111', role: 'agent', owner_id: '22222222-2222-2222-2222-222222222222' },
      chainPosition: position,
      previousHashHex: previousHash,
      subject: [{ name: 'record_id', digest: { sha256: sha256(Buffer.from(PLATFORM)).toString('hex') } }],
      predicate: { record_id: PLATFORM, entry_type: 'AUTH_KEY_ROTATED', payload },
    }, key);
    out.push({
      id: `entry-platform-${position}`,
      record_id: PLATFORM,
      chain_key: PLATFORM,
      entry_type: 'AUTH_KEY_ROTATED',
      payload,
      payload_hash: envelope.payloadHash,
      previous_hash: previousHash,
      chain_position: position,
      cose_sign1: envelope.base64,
      signing_key_id: key.keyId,
      actor_key_id: '11111111-1111-1111-1111-111111111111',
      actor_role: 'agent',
      actor_owner_id: '22222222-2222-2222-2222-222222222222',
      created_at: `2026-02-01T00:00:0${position}.000Z`,
    });
  }
  return out;
}

/** `count` entries of one record chain; `tag` changes what each signs, so two builds of a chain differ. */
function recordChain(recordId: string, count: number, key: KeyMaterial, tag = ''): Dump['vaultEntries'] {
  const out: Dump['vaultEntries'] = [];
  for (let position = 1; position <= count; position++) {
    out.push(buildVaultEntry({
      recordId,
      position,
      previousHash: out[position - 2]?.payload_hash ?? null,
      entryType: position === 1 ? 'RECORD_CREATED' : 'RECORD_STATE_CHANGE',
      payload: { r: recordId, n: position, tag },
      key,
      createdAt: `2026-02-02T00:00:0${position}.000Z`,
    }));
  }
  return out;
}

interface SealOpts {
  /** The position the seal names for record A; default its tip (3). */
  sealedAtA?: number;
  /** Leave these chains (by dump chain key) out of the seal's tree. */
  omit?: string[];
  /** Write no closure, no seal: the classical key is not retired yet. */
  unretired?: boolean;
}

interface Built {
  dump: Dump & { historySeals: HistorySealDump[]; historySealLeaves: HistorySealLeafDump[] };
  classical: TestKey;
  classicalMaterial: KeyMaterial;
  pq: TestKey;
  pin: string;
  recordA: string;
  recordB: string;
  sealId: string;
}

/**
 * A dump whose entries the Ed25519 key signed: the platform-ops chain (2),
 * record A (3, with a checkpoint at 3), record B (2) and one schema chain
 * (2). The ML-DSA key succeeded the Ed25519 key, then retired it with a seal
 * over all four chains' tips.
 */
function sealed(opts: SealOpts = {}): Built {
  const material = generateKey();
  const classical = fromMaterial(material);
  const pq = makePq();
  const platform = platformChain(2, material);
  const a = recordChain('rec-a', 3, material);
  const b = recordChain('rec-b', 2, material);
  const schema = recordChain('schema-src', 2, material).map((e) => ({ ...e, chain_key: SCHEMA }));
  const recordA = a[0]!.record_id!;
  const recordB = b[0]!.record_id!;
  const checkpoint = buildVaultCheckpoint('rec-a', 3, a[2]!.payload_hash, material);

  const tips: Array<[string, number, string]> = [
    [PLATFORM, 2, platform[1]!.payload_hash],
    [recordA, opts.sealedAtA ?? 3, a[(opts.sealedAtA ?? 3) - 1]!.payload_hash],
    [recordB, 2, b[1]!.payload_hash],
    [SCHEMA, 2, schema[1]!.payload_hash],
  ];
  const inTree = tips
    .filter(([key]) => !(opts.omit ?? []).includes(key))
    .map(([key, position, hash]) => ({ chainKey: batchChainKey(key), position, hash }))
    .toSorted((x, y) => x.chainKey.localeCompare(y.chainKey));
  const leaves = inTree.map((l) => leafBytes(l.chainKey, l.position, l.hash));
  const root = Uint8Array.from(merkleRoot(leaves));
  const sealId = randomUUID();

  const genesis = keyStatement('genesis', classical, { signers: [classical], activatedAt: T0, createdAt: '2026-01-01T00:00:00.000100Z' });
  const succession = keyStatement('succession', pq, { endorser: classical, signers: [classical, pq], activatedAt: SUCCEEDED, createdAt: '2026-05-01T00:00:00.000100Z' });
  const closure = keyStatement('closure', classical, {
    endorser: pq,
    signers: [pq],
    activatedAt: T0,
    retiredAt: RETIRED,
    createdAt: '2026-05-02T00:00:00.000100Z',
    history: { seal: sealId, root, treeSize: leaves.length },
  });
  const sealPayload = cborEncode({
    typ: 'history-seal',
    iss: ISS,
    seal: sealId,
    treeSize: leaves.length,
    root,
    leaf: LEAF_FORMAT,
    subject: { kid: classical.kid, spkiSha256: classical.digest, alg: classical.alg, activatedAt: T0, retiredAt: RETIRED },
    closure: closure.digest,
    iat: Math.floor(Date.parse(RETIRED) / 1000),
  }, rfc8949EncodeOptions);

  const unretired = opts.unretired === true;
  const dump: Built['dump'] = {
    vaultEntries: [...platform, ...a, ...b, ...schema],
    vaultCheckpoints: [checkpoint],
    signingKeys: [
      { key_id: classical.kid, public_key: classical.publicKey, algorithm: 'Ed25519', status: unretired ? 'active' : 'retired', activated_at: ms(T0), retired_at: unretired ? null : ms(RETIRED), retired_by: null },
      { key_id: pq.kid, public_key: pq.publicKey, algorithm: 'ML-DSA-87', status: 'active', activated_at: ms(SUCCEEDED), retired_at: null, retired_by: null },
    ],
    keyStatements: unretired ? [genesis.row, succession.row] : [genesis.row, succession.row, closure.row],
    orgAdminReads: [],
    orgAdminReadsCheckpoints: [],
    historySeals: unretired ? [] : [{
      id: sealId,
      retired_key_id: classical.kid,
      signing_key_id: pq.kid,
      tree_size: leaves.length,
      root_hash: Buffer.from(root).toString('hex'),
      cose_sign1: signSign1(sealPayload, pq, SEAL_CTY),
      created_at: '2026-05-02T00:00:00.000200Z',
    }],
    historySealLeaves: unretired ? [] : inTree.map((l, i) => ({
      seal_id: sealId,
      leaf_index: i,
      chain_key: l.chainKey,
      chain_position: l.position,
      entry_hash: l.hash,
      audit_path: merklePath(leaves, i).map((h) => h.toString('hex')),
    })),
  };
  return { dump, classical, classicalMaterial: material, pq, pin: `sha256:${pq.digest}`, recordA, recordB, sealId };
}

const verify = (b: Built): VerifyReport => verifyDump(b.dump, { trustAnchors: [b.pin] });
const codes = (report: VerifyReport): FailureCode[] => report.vault.failures.map((f) => f.code);
const ENTRIES = 9;

const scratch: string[] = [];
afterAll(() => { for (const dir of scratch) rmSync(dir, { recursive: true, force: true }); });

/** Write a dump to a directory the CLI can read, with or without the two seal files. */
function onDisk(dump: Built['dump'], withSealFiles = true): string {
  const dir = mkdtempSync(join(tmpdir(), 'agledger-seal-'));
  scratch.push(dir);
  const nd = (rows: readonly unknown[]) => rows.map((r) => JSON.stringify(r)).join('\n') + (rows.length > 0 ? '\n' : '');
  writeFileSync(join(dir, 'audit_vault.ndjson'), nd(dump.vaultEntries));
  writeFileSync(join(dir, 'vault_checkpoints.ndjson'), nd(dump.vaultCheckpoints));
  writeFileSync(join(dir, 'vault_signing_keys.ndjson'), nd(dump.signingKeys));
  writeFileSync(join(dir, 'vault_key_statements.ndjson'), nd(dump.keyStatements));
  writeFileSync(join(dir, 'org_admin_reads.ndjson'), nd(dump.orgAdminReads));
  writeFileSync(join(dir, 'org_admin_reads_checkpoints.ndjson'), nd(dump.orgAdminReadsCheckpoints));
  if (withSealFiles) {
    writeFileSync(join(dir, 'vault_history_seals.ndjson'), nd(dump.historySeals));
    writeFileSync(join(dir, 'vault_history_seal_leaves.ndjson'), nd(dump.historySealLeaves));
  }
  return dir;
}

describe('a dump whose classical entries are held to the history seal', () => {
  it('reads trusted from the ML-DSA pin, every chain sealed under its own chain key', () => {
    const b = sealed();
    const report = verify(b);
    expect(report.vault.failures).toEqual([]);
    expect(report.keyTrust.findings).toEqual([]);
    expect(report.verdict).toBe('trusted');
    expect(report.vault).toMatchObject({ sealedEntries: ENTRIES, unsealedEntries: 0, unsealedKeys: [], historySealCount: 1 });
    expect(report.vault.optionalChecks.history_seal).toBe('applied');
  });

  it('reads the two files from a dump directory, and the CLI says how the entries were sealed', () => {
    const b = sealed();
    const dir = onDisk(b.dump);
    const report = verifyDumpStreaming(dir, undefined, { trustAnchors: [b.pin] });
    expect(report.verdict).toBe('trusted');
    expect(report.vault.sealedEntries).toBe(ENTRIES);
    const text = runCli([dir, '--trust-anchor', b.pin]);
    expect(text.exitCode).toBe(0);
    expect(text.stdout).toContain('[PASS]');
    expect(text.stdout).toMatch(/history seal: sealed=9 unsealed=0 seals=1 \(9 signed by an Ed25519, ES256 or ES384 key, each at or below its chain's tip/);
    const json = JSON.parse(runCli([dir, '--trust-anchor', b.pin, '-f', 'json']).stdout) as VerifyReport;
    expect(json.vault).toMatchObject({ sealedEntries: ENTRIES, unsealedEntries: 0, unsealedKeys: [], historySealCount: 1 });
  });

  it('an entry above the sealed position fails HISTORY_SEAL_EXCEEDED, and so does a checkpoint there', () => {
    const b = sealed({ sealedAtA: 2 });
    const report = verify(b);
    expect(report.verdict).toBe('failed');
    const exceeded = report.vault.failures.filter((f) => f.code === 'HISTORY_SEAL_EXCEEDED');
    expect(exceeded.map((f) => [f.scopeId, f.position])).toEqual([[b.recordA, 3], [b.recordA, 3]]);
    expect(exceeded[1]!.message).toContain('Checkpoint at position 3');
    expect(new Set(codes(report))).toEqual(new Set(['HISTORY_SEAL_EXCEEDED']));
    expect(report.vault.sealedEntries).toBe(ENTRIES - 1);
  });

  it('a record chain the seal has no leaf for fails HISTORY_SEAL_MISSING_CHAIN', () => {
    const recordB = stableUuidFromString('rec-b');
    const report = verify(sealed({ omit: [recordB] }));
    expect(new Set(codes(report))).toEqual(new Set(['HISTORY_SEAL_MISSING_CHAIN']));
    expect(new Set(report.vault.failures.map((f) => f.scopeId))).toEqual(new Set([recordB]));
  });

  it.each([
    ['the platform-ops chain', PLATFORM],
    ['the schema chain', SCHEMA],
  ])('%s is looked up under its own leaf: with it left out, only that chain fails', (_name, chainKey) => {
    const report = verify(sealed({ omit: [chainKey] }));
    expect(new Set(codes(report))).toEqual(new Set(['HISTORY_SEAL_MISSING_CHAIN']));
    expect(new Set(report.vault.failures.map((f) => f.scopeId))).toEqual(new Set([chainKey]));
  });

  it('a chain rewritten and re-signed under the classical key fails: the sealed tip is not the entry the dump holds', () => {
    const b = sealed();
    const forged = recordChain('rec-a', 3, b.classicalMaterial, 'forged');
    b.dump.vaultEntries = b.dump.vaultEntries.map((e) => (e.record_id === b.recordA ? forged[e.chain_position - 1]! : e));
    b.dump.vaultCheckpoints = [];
    const report = verify(b);
    expect(report.verdict).toBe('failed');
    expect(new Set(codes(report))).toEqual(new Set(['HISTORY_SEAL_INVALID']));
    expect(report.vault.failures[0]!.message).toContain('the entry at that position hashes to');
    expect(new Set(report.vault.failures.map((f) => f.scopeId))).toEqual(new Set([b.recordA]));
  });

  it.each([
    ['a seal signature with one bit flipped', (b: Built) => {
      const raw = Buffer.from(b.dump.historySeals[0]!.cose_sign1, 'base64');
      raw[raw.length - 1] = raw.at(-1)! ^ 1;
      b.dump.historySeals[0]!.cose_sign1 = raw.toString('base64');
    }],
    ['a root_hash column the seal does not sign', (b: Built) => { b.dump.historySeals[0]!.root_hash = 'ee'.repeat(32); }],
    ['a seal filed for another key', (b: Built) => { b.dump.historySeals[0]!.retired_key_id = b.pq.kid; }],
  ])('%s fails every classical entry HISTORY_SEAL_INVALID', (_name, tamper) => {
    const b = sealed();
    tamper(b);
    const report = verify(b);
    expect(report.verdict).toBe('failed');
    expect(new Set(codes(report))).toEqual(new Set(['HISTORY_SEAL_INVALID']));
    expect(report.vault.sealedEntries).toBe(0);
  });

  it('a leaf whose path does not reach the signed root fails that chain HISTORY_SEAL_INVALID', () => {
    const b = sealed();
    const leaf = b.dump.historySealLeaves.find((l) => l.chain_key === b.recordB)!;
    leaf.audit_path[0] = 'dd'.repeat(32);
    const report = verify(b);
    expect(new Set(codes(report))).toEqual(new Set(['HISTORY_SEAL_INVALID']));
    expect(new Set(report.vault.failures.map((f) => f.scopeId))).toEqual(new Set([b.recordB]));
  });

  it('with no trust anchors nothing is held to a seal, even a tampered one', () => {
    const b = sealed({ sealedAtA: 1 });
    b.dump.historySeals[0]!.root_hash = 'ee'.repeat(32);
    const report = verifyDump(b.dump);
    expect(report.ok).toBe(true);
    expect(report.verdict).toBe('unanchored');
    expect(report.vault.optionalChecks.history_seal).toBe('skipped_no_input');
    expect(report.vault).toMatchObject({ sealedEntries: 0, unsealedEntries: 0, historySealCount: 1 });
    const text = runCli([onDisk(b.dump)]);
    expect(text.stdout).toContain('history seal: seals=1 (not checked: no --trust-anchor was given');
  });

  it('a pin on the classical key from before the move to ML-DSA reads unanchored, exit 3, and names the key to pin', () => {
    const b = sealed();
    const old = `sha256:${b.classical.digest}`;
    const report = verifyDump(b.dump, { trustAnchors: [old] });
    expect(report.ok).toBe(false);
    expect(report.verdict).toBe('unanchored');
    expect(report.keyTrust.successorPins).toEqual([b.pin]);
    expect(verifyDump(b.dump, { trustAnchors: [old, b.pin] }).verdict).toBe('trusted');
    const dir = onDisk(b.dump);
    expect(verifyDumpStreaming(dir, undefined, { trustAnchors: [old] }).verdict).toBe('unanchored');
    const text = runCli([dir, '--trust-anchor', old]);
    expect(text.exitCode).toBe(3);
    expect(text.stdout).toMatch(/^\[NOT ANCHORED\] AGLedger offline verification \(dump\)/);
    expect(text.stdout.replaceAll(/\s+/g, ' ')).toContain(pinPredatesDetail([b.pin]));
    expect(text.stdout).toContain('(each follows from the old pin, as the headline says; not evidence of tampering)');
    const json = JSON.parse(runCli([dir, '--trust-anchor', old, '-f', 'json']).stdout) as VerifyReport;
    expect(json.verdict).toBe('unanchored');
    expect(json.keyTrust.successorPins).toEqual([b.pin]);
    expect(runCli([dir, '--trust-anchor', old, '--trust-anchor', b.pin]).exitCode).toBe(0);
  });

  it('a stale pin excuses nothing else: a chain above its sealed tip still fails, exit 1', () => {
    const b = sealed({ sealedAtA: 2 });
    const old = `sha256:${b.classical.digest}`;
    const report = verifyDump(b.dump, { trustAnchors: [old] });
    expect(report.keyTrust.successorPins).toEqual([b.pin]);
    expect(report.verdict).toBe('failed');
    expect(runCli([onDisk(b.dump), '--trust-anchor', old]).exitCode).toBe(1);
  });

  it('a walk pinned to the classical key reaches no ML-DSA key, so it is held to no seal', () => {
    const b = sealed({ sealedAtA: 1 });
    const report = verifyDump(b.dump, { trustAnchors: [`sha256:${b.classical.digest}`] });
    expect(report.vault.optionalChecks.history_seal).toBe('skipped_no_input');
    expect(report.vault.sealedEntries).toBe(0);
    expect(codes(report)).not.toContain('HISTORY_SEAL_EXCEEDED');
  });
});

describe('a classical key no seal covers', () => {
  it('leaves its entries valid and unsealed, never trusted, and says what seals it', () => {
    const b = sealed({ unretired: true });
    const report = verify(b);
    expect(report.ok).toBe(true);
    expect(report.vault.failures).toEqual([]);
    expect(report.verdict).toBe('unanchored');
    expect(report.vault.sealedEntries).toBe(0);
    expect(report.vault.unsealedEntries).toBe(ENTRIES);
    expect(report.vault.unsealedKeys).toHaveLength(1);
    expect(report.vault.unsealedKeys[0]!.keyId).toBe(b.classical.kid);
    expect(report.vault.unsealedKeys[0]!.detail).toContain('Retire it on the Server');
  });

  it('exits as a pinned unanchored dump does, and the text names the key and never reads trusted', () => {
    const b = sealed({ unretired: true });
    const dir = onDisk(b.dump);
    const text = runCli([dir, '--trust-anchor', b.pin]);
    expect(text.exitCode).toBe(3);
    expect(text.stdout).toContain('[VERIFIED, NOT ANCHORED]');
    expect(text.stdout).not.toContain('[PASS]');
    expect(text.stdout).toContain(`unsealed key ${b.classical.kid}: `);
    expect(text.stdout).toMatch(/history seal: sealed=0 unsealed=9 seals=0 \(9 signed by a key no seal covers/);
    const json = JSON.parse(runCli([dir, '--trust-anchor', b.pin, '-f', 'json']).stdout) as VerifyReport;
    expect(json.verdict).toBe('unanchored');
    expect(json.vault.unsealedKeys.map((k) => k.keyId)).toEqual([b.classical.kid]);
  });

  it('a dump with the two seal files left out reads unsealed, not trusted: leaving them out switches nothing off', () => {
    const b = sealed();
    const dir = onDisk(b.dump, false);
    const report = verifyDumpStreaming(dir, undefined, { trustAnchors: [b.pin] });
    expect(report.ok).toBe(true);
    expect(report.verdict).toBe('unanchored');
    expect(report.vault).toMatchObject({ sealedEntries: 0, unsealedEntries: ENTRIES, historySealCount: 0 });
    expect(report.vault.unsealedKeys[0]!.detail).toContain('no history seal written at or after');
    const text = runCli([dir, '--trust-anchor', b.pin]);
    expect(text.exitCode).toBe(3);
    expect(text.stdout).toContain('take the dump again with vault_history_seals.ndjson and vault_history_seal_leaves.ndjson');
  });
});
