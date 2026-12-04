/**
 * Anchor documents and RESTORE_EPOCH acknowledgements in the shapes the
 * Server writes them, signed by the same minimal producer as fixtures.ts, plus
 * the conformance corpus's export re-signed under a key a test holds.
 */
import { createPrivateKey, hash, randomUUID, sign as nodeSign } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { decode as cborDecode, encode as cborEncode, rfc8949EncodeOptions } from 'cborg';
import type { RecordAuditExportInput } from '@agledger/verify-core';
import { DEFAULT_FILENAMES } from '../src/loader.js';
import type { Dump } from '../src/types.js';
import { buildCoseSign1, type KeyMaterial } from './fixtures.js';

export const PLATFORM_OPS = '00000000-0000-0000-0000-000000000000';
const ISS = 'https://api.example.test';
const uuidBytesHex = (uuid: string): string => uuid.replaceAll('-', '');

export interface AnchorSpec {
  chainKey: string;
  position: number;
  tip: string;
  iat: number;
}

/** An anchor document over `spec`, signed by `key`. */
export function anchorDoc(key: KeyMaterial, spec: AnchorSpec, instanceId = 'default'): Record<string, unknown> {
  const envelope = buildCoseSign1({
    kind: 'vault-checkpoint',
    kidHex: key.keyId,
    iss: ISS,
    sub: spec.chainKey,
    iat: spec.iat,
    actor: { key_id: PLATFORM_OPS, role: 'platform', owner_id: PLATFORM_OPS },
    chainPosition: spec.position,
    previousHashHex: null,
    subject: [{ name: 'record_id', digest: { sha256: hash('sha256', Buffer.from(uuidBytesHex(spec.chainKey), 'hex'), 'hex') } }],
    predicate: { chain_tip_hash: `sha256:${spec.tip}`, range: { start: 1, end: spec.position }, count: spec.position },
  }, key);
  return {
    version: 2,
    instanceId,
    recordId: spec.chainKey,
    chainPosition: spec.position,
    payloadHash: spec.tip,
    coseSign1: envelope.base64,
    signingKeyId: key.keyId,
    anchoredAt: new Date(spec.iat * 1000 + 2000).toISOString(),
  };
}

export interface Covered { recordId: string; lo: number; hi: number; finding: 'rewound' | 'missing_locally' | 'fork' }

/** A RESTORE_EPOCH row on the platform-ops chain acknowledging `covered`, as a dump holds it. */
export function restoreEpochRow(key: KeyMaterial, position: number, previousHash: string | null, iat: number, covered: Covered[]): Dump['vaultEntries'][number] {
  const acknowledgedBy = randomUUID();
  const payload = {
    reason: 'rewind_acknowledged',
    detectedAt: new Date((iat - 600) * 1000).toISOString(),
    evidence: { source: 'anchor_verify' },
    acknowledgedBy,
    scittTreeSizes: [],
    coveredFindings: covered,
  };
  const envelope = buildCoseSign1({
    kind: 'record-state',
    kidHex: key.keyId,
    iss: ISS,
    sub: PLATFORM_OPS,
    iat,
    actor: { key_id: acknowledgedBy, role: 'platform', owner_id: PLATFORM_OPS },
    chainPosition: position,
    previousHashHex: previousHash,
    subject: [{ name: 'record_id', digest: { sha256: hash('sha256', PLATFORM_OPS, 'hex') } }],
    predicate: { payload, record_id: PLATFORM_OPS, entry_type: 'RESTORE_EPOCH' },
  }, key);
  return {
    id: randomUUID(),
    record_id: PLATFORM_OPS,
    chain_key: PLATFORM_OPS,
    entry_type: 'RESTORE_EPOCH',
    payload,
    payload_hash: envelope.payloadHash,
    previous_hash: previousHash,
    chain_position: position,
    cose_sign1: envelope.base64,
    signing_key_id: key.keyId,
    actor_key_id: acknowledgedBy,
    actor_role: 'platform',
    actor_owner_id: PLATFORM_OPS,
    created_at: new Date(iat * 1000 + 120).toISOString(),
  } as Dump['vaultEntries'][number];
}

/** Write a dump to a new directory, as the dump tool lays it out. */
export function writeDumpDir(dump: Dump): string {
  const dir = mkdtempSync(join(tmpdir(), 'agledger-verify-anchors-'));
  const files: Record<keyof typeof DEFAULT_FILENAMES, readonly unknown[]> = {
    vaultEntries: dump.vaultEntries,
    vaultCheckpoints: dump.vaultCheckpoints,
    signingKeys: dump.signingKeys,
    keyStatements: dump.keyStatements,
    orgAdminReads: dump.orgAdminReads,
    orgAdminReadsCheckpoints: dump.orgAdminReadsCheckpoints,
  };
  for (const [k, name] of Object.entries(DEFAULT_FILENAMES) as Array<[keyof typeof DEFAULT_FILENAMES, string]>) {
    const lines = files[k].map((r) => JSON.stringify(r)).join('\n');
    writeFileSync(join(dir, name), lines + (lines ? '\n' : ''));
  }
  return dir;
}

/** Write each document under `root` at the path its bucket key gives. */
export function writeAnchorTree(root: string, docs: ReadonlyArray<Record<string, unknown>>): void {
  for (const d of docs) {
    const path = join(root, 'vault-anchors', String(d['instanceId']), String(d['recordId']), `${String(d['chainPosition'])}.json`);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, JSON.stringify(d));
  }
}

const VALID_EXPORT = join(import.meta.dirname, '..', 'testdata', 'conformance', 'export', 'valid.json');

/** The corpus's valid export, its entries re-signed under `key` and relinked, with `key` its only published key and no window. */
export function exportUnder(key: KeyMaterial): RecordAuditExportInput {
  const exp = JSON.parse(readFileSync(VALID_EXPORT, 'utf8')) as RecordAuditExportInput;
  const priv = createPrivateKey({ key: Buffer.from(key.privateKeyDerB64, 'base64'), format: 'der', type: 'pkcs8' });
  let prev: Buffer | null = null;
  for (const e of exp.entries) {
    const [prot0, , payload] = cborDecode(Buffer.from(e.integrity.coseSign1, 'base64').subarray(1), { useMaps: true }) as [Uint8Array, unknown, Uint8Array];
    const header = cborDecode(prot0, { useMaps: true }) as Map<number, unknown>;
    header.set(1, -8);
    header.set(4, Uint8Array.from(Buffer.from(key.keyId, 'hex')));
    (header.get(-65537) as Map<number, unknown>).set(2, prev === null ? null : Uint8Array.from(prev));
    const prot = cborEncode(header, rfc8949EncodeOptions);
    const sig = nodeSign(null, cborEncode(['Signature1', prot, new Uint8Array(0), payload], rfc8949EncodeOptions), priv);
    const envelope = Buffer.concat([Buffer.from([0xd2]), Buffer.from(cborEncode([prot, new Map(), payload, Uint8Array.from(sig)], rfc8949EncodeOptions))]);
    const h = Buffer.from(hash('sha256', envelope, 'hex'), 'hex');
    e.integrity.coseSign1 = envelope.toString('base64');
    e.integrity.payloadHash = h.toString('hex');
    e.integrity.previousHash = prev === null ? null : prev.toString('hex');
    e.integrity.signingKeyId = key.keyId;
    prev = h;
  }
  exp.exportMetadata.signingPublicKeys = { [key.keyId]: key.publicKeyDerB64 };
  delete exp.exportMetadata.signingKeyWindows;
  delete exp.exportMetadata.signingKeyStatements;
  return exp;
}
