import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EXIT_CANNOT_VERIFY, EXIT_NOT_ANCHORED, EXIT_OK, EXIT_VERIFICATION_FAILED, HELP_TEXT, runCli } from '../src/cli.js';
import { buildBin } from './built-bin.js';

/**
 * The org-read log as the API serves it. The documents in fixtures/read-log
 * are a Server 3.0.0 dump's read log (two leaves, one signed tree head) in
 * the shapes GET /v1/audit/org-reads, .../checkpoints and .../proof serve:
 * the envelopes and signatures are the Server's own, and the proof's path is
 * computed here per RFC 9162.
 */
const FIX = join(import.meta.dirname, 'fixtures', 'read-log');
const KEYS = join(FIX, 'verification-keys.json');
const CHECKPOINT = join(FIX, 'checkpoint.json');
const PIN = 'sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e';
const OTHER_PIN = `sha256:${'ab'.repeat(32)}`;
const at = (name: string) => join(FIX, name);
const read = (name: string) => JSON.parse(readFileSync(at(name), 'utf8')) as Record<string, unknown>;

let dir: string;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'verify-read-log-'));
});
afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});
const write = (name: string, value: unknown): string => {
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify(value));
  return path;
};
const json = (args: string[]) => {
  const r = runCli([...args, '-f', 'json']);
  return { status: r.exitCode, body: JSON.parse(r.stdout) as Record<string, unknown> & { verdict: string; brokenAt?: { code: string } } };
};

describe('a tree head', () => {
  it('is trusted under the pin, unanchored without it, and not anchored under another pin', () => {
    const trusted = runCli([CHECKPOINT, '--keys', KEYS, '--trust-anchor', PIN]);
    expect(trusted.exitCode).toBe(EXIT_OK);
    expect(trusted.stdout).toMatch(/^\[PASS\] AGLedger offline verification \(org-read tree head\)/);
    expect(trusted.stdout).toMatch(/signature {9}: verified \(key 15d63684b387235c/);
    const bare = runCli([CHECKPOINT, '--keys', KEYS]);
    expect(bare.exitCode).toBe(EXIT_OK);
    expect(bare.stdout).toMatch(/^\[VERIFIED, NOT ANCHORED\]/);
    expect(json([CHECKPOINT, '--keys', KEYS]).body.verdict).toBe('unanchored');
    const other = runCli([CHECKPOINT, '--keys', KEYS, '--trust-anchor', OTHER_PIN]);
    expect(other.exitCode).toBe(EXIT_NOT_ANCHORED);
  });

  it('fails with an altered root, tree size or signature', () => {
    const cp = read('checkpoint.json');
    for (const [name, edit] of [
      ['root', { rootHash: '00'.repeat(32) }],
      ['size', { treeSize: 3 }],
    ] as const) {
      const r = json([write(`cp-${name}.json`, { ...cp, ...edit }), '--keys', KEYS, '--trust-anchor', PIN]);
      expect(r.status).toBe(EXIT_VERIFICATION_FAILED);
      expect(r.body.brokenAt?.code).toBe('TENANT_CHECKPOINT_CLAIM_MISMATCH');
    }
    const bytes = Buffer.from(cp['coseSign1Base64'] as string, 'base64');
    bytes[bytes.length - 1] = bytes.at(-1)! ^ 0x01;
    const sig = json([write('cp-sig.json', { ...cp, coseSign1Base64: bytes.toString('base64') }), '--keys', KEYS, '--trust-anchor', PIN]);
    expect(sig.status).toBe(EXIT_VERIFICATION_FAILED);
    expect(sig.body.brokenAt?.code).toBe('TENANT_CHECKPOINT_SIGNATURE_INVALID');
    const text = runCli([write('cp-sig2.json', { ...cp, coseSign1Base64: bytes.toString('base64') }), '--keys', KEYS]);
    expect(text.stdout).toMatch(/^\[FAIL\]/);
    expect(text.stdout).toContain('broken at: [TENANT_CHECKPOINT_SIGNATURE_INVALID]');
  });

  it('fails under a key the --keys file does not hold, naming --keys', () => {
    const keys = read('verification-keys.json') as { data: Array<Record<string, unknown>> };
    const other = generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    const swapped = write('keys-swapped.json', { data: keys.data.map((k) => ({ ...k, publicKey: other })) });
    const r = json([CHECKPOINT, '--keys', swapped]);
    expect(r.status).toBe(EXIT_VERIFICATION_FAILED);
    const empty = json([CHECKPOINT, '--keys', write('keys-empty.json', { data: [] })]);
    expect(empty.body.brokenAt?.code).toBe('CHAIN_SIGNATURE_MISSING_KEY');
    expect(JSON.stringify(empty.body.brokenAt)).toContain('--keys');
  });

  it('verifies a witness co-signature under --cosign-key, and fails an altered one', () => {
    const cp = read('checkpoint.json');
    const witness = generateKeyPairSync('ed25519');
    const spki = witness.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    const sig = sign(null, Buffer.from(cp['coseSign1Base64'] as string, 'base64'), witness.privateKey);
    const cosigned = (s: Buffer) => ({ ...cp, witnessKeyId: 'auditor', witnessSignature: s.toString('base64'), witnessCosignedAt: '2026-12-03T09:00:00.000Z', nextSteps: [] });
    const good = runCli([write('cosigned.json', cosigned(sig)), '--keys', KEYS, '--trust-anchor', PIN, '--cosign-key', `auditor=${spki}`]);
    expect(good.exitCode).toBe(EXIT_OK);
    expect(good.stdout).toMatch(/co-signature {6}: verified \(witness auditor/);
    const altered = Buffer.from(sig);
    altered[3]! ^= 0x01;
    const bad = json([write('cosigned-bad.json', cosigned(altered)), '--keys', KEYS, '--trust-anchor', PIN, '--cosign-key', `auditor=${spki}`]);
    expect(bad.status).toBe(EXIT_VERIFICATION_FAILED);
    expect(bad.body.brokenAt?.code).toBe('TENANT_CHECKPOINT_COSIGNATURE_INVALID');
    const unkeyed = runCli([write('cosigned-nokey.json', cosigned(sig)), '--keys', KEYS, '--trust-anchor', PIN]);
    expect(unkeyed.exitCode).toBe(EXIT_OK);
    expect(unkeyed.stdout).toContain('not checked (no --cosign-key for its witnessKeyId)');
    const required = json([CHECKPOINT, '--keys', KEYS, '--trust-anchor', PIN, '--require-cosignature']);
    expect(required.status).toBe(EXIT_VERIFICATION_FAILED);
    expect(required.body.brokenAt?.code).toBe('TENANT_CHECKPOINT_COSIGNATURE_INVALID');
  });
});

describe('an inclusion proof', () => {
  it('holds from the listing row, a page of them, the dump row, or the proof alone', () => {
    for (const leaf of [['--leaf', at('entry.json')], ['--leaf', at('org-reads.json')], ['--leaf', at('dump-row.json')], []]) {
      const r = json([CHECKPOINT, '--keys', KEYS, '--trust-anchor', PIN, '--proof', at('proof.json'), ...leaf]);
      expect(r.status).toBe(EXIT_OK);
      expect(r.body['kind']).toBe('org-read-proof');
      expect(r.body['inclusion']).toBe('included');
    }
    const row = json([CHECKPOINT, '--keys', KEYS, '--proof', at('proof.json'), '--leaf', at('dump-row.json')]);
    expect(row.body['leaf']).toMatchObject({ source: 'envelope', signature: 'verified', fieldsBound: true });
    const entry = runCli([CHECKPOINT, '--keys', KEYS, '--proof', at('proof.json'), '--leaf', at('entry.json')]);
    expect(entry.stdout).toContain('bound to nothing signed');
  });

  it('fails a wrong index, a wrong path byte, and a leaf whose bytes moved under its served hash', () => {
    const proof = read('proof.json') as { path: string[]; leafIndex: number };
    const wrongIndex = json([CHECKPOINT, '--keys', KEYS, '--proof', write('proof-index.json', { ...proof, leafIndex: 0 })]);
    expect(wrongIndex.status).toBe(EXIT_VERIFICATION_FAILED);
    expect(wrongIndex.body.brokenAt?.code).toBe('TENANT_READ_PROOF_INVALID');
    const path = [...proof.path];
    path[0] = `${path[0]!.slice(0, 63)}${path[0]!.endsWith('0') ? '1' : '0'}`;
    const wrongPath = json([CHECKPOINT, '--keys', KEYS, '--proof', write('proof-path.json', { ...proof, path })]);
    expect(wrongPath.body.brokenAt?.code).toBe('TENANT_READ_PROOF_INVALID');
    const row = read('dump-row.json');
    const bytes = Buffer.from(row['cose_sign1'] as string, 'base64');
    bytes[bytes.length - 2] = bytes.at(-2)! ^ 0x01;
    const moved = json([CHECKPOINT, '--keys', KEYS, '--proof', at('proof.json'), '--leaf', write('row-moved.json', { ...row, cose_sign1: bytes.toString('base64') })]);
    expect(moved.status).toBe(EXIT_VERIFICATION_FAILED);
    expect(moved.body.brokenAt?.code).toBe('TENANT_READ_LEAF_HASH_MISMATCH');
    // No signature was reached: the bytes do not hash to the leaf hash.
    expect((moved.body as unknown as { leaf: { signature: string } }).leaf.signature).toBe('not_checked');
    const movedText = runCli([CHECKPOINT, '--keys', KEYS, '--proof', at('proof.json'), '--leaf', join(dir, 'row-moved.json')]).stdout.replaceAll(/\s+/g, ' ');
    expect(movedText).toContain("from the dump row's envelope: its bytes do not hash to the leaf hash served beside it, so its signature was not checked and its columns are NOT bound");
    expect(movedText).not.toContain('signature FAILED');
  });
});

describe('a walk of the listings', () => {
  it('recomputes the signed root from the leaves, in either order of the files', () => {
    for (const files of [[at('org-reads.json'), at('checkpoints.json')], [at('checkpoints.json'), at('org-reads.json')]]) {
      const r = json([...files, '--keys', KEYS, '--trust-anchor', PIN]);
      expect(r.status).toBe(EXIT_OK);
      expect(r.body['kind']).toBe('org-read-log');
      expect(r.body['heldTo']).toMatchObject({ by: 'signed_checkpoint', treeSize: 2 });
    }
    const text = runCli([at('org-reads.json'), at('checkpoints.json'), '--keys', KEYS, '--trust-anchor', PIN]);
    expect(text.stdout).toContain('root recomputed from the leaves');
    expect(text.stdout).toMatch(/held to {11}: signed tree head 01a23af5-a06d-7378-9720-4354bb20ab75 at size 2/);
  });

  it('fails a leaf hash the tree head did not sign', () => {
    const page = read('org-reads.json') as { data: Array<Record<string, unknown>> };
    page.data[1]!['leafHash'] = 'cd'.repeat(32);
    const r = json([write('org-reads-edited.json', page), at('checkpoints.json'), '--keys', KEYS, '--trust-anchor', PIN]);
    expect(r.status).toBe(EXIT_VERIFICATION_FAILED);
    expect(r.body.brokenAt?.code).toBe('TENANT_CHECKPOINT_ROOT_MISMATCH');
  });
});

describe('usage', () => {
  it('needs --keys for a tree head, and names the flags that do not apply', () => {
    const noKeys = runCli([CHECKPOINT]);
    expect(noKeys.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(noKeys.stderr).toContain('pass --keys');
    const stray = runCli([CHECKPOINT, '--keys', KEYS, '--expected-entry-count', '2']);
    expect(stray.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(stray.stderr).toContain('--expected-entry-count does not apply to the org-read log');
    const proofAsTarget = runCli([at('proof.json'), '--keys', KEYS]);
    expect(proofAsTarget.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(proofAsTarget.stderr).toContain('--proof');
    const leafNoProof = runCli([CHECKPOINT, '--keys', KEYS, '--leaf', at('entry.json')]);
    expect(leafNoProof.exitCode).toBe(EXIT_CANNOT_VERIFY);
    const badCosign = runCli([CHECKPOINT, '--keys', KEYS, '--cosign-key', 'nokey']);
    expect(badCosign.stderr).toContain('<witnessKeyId>=<key>');
    const badWitnessKey = json([CHECKPOINT, '--keys', KEYS, '--cosign-key', 'w=bm90IGEga2V5']);
    expect(badWitnessKey.status).toBe(EXIT_CANNOT_VERIFY);
    expect(badWitnessKey.body).toMatchObject({ ok: false, error: { kind: 'input' } });
  });

  it('refuses the read-log flags on another input', () => {
    const r = runCli([join(import.meta.dirname, 'fixtures', 'live-4.0.0'), '--proof', at('proof.json')]);
    expect(r.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(r.stderr).toContain('--proof applies to the org-read log');
  });

  it('documents the read-log run in --help', () => {
    expect(HELP_TEXT).toContain('agledger-verify <checkpoint.json> --keys <file>');
    expect(HELP_TEXT).toContain('--cosign-key <id>=<key>');
    expect(HELP_TEXT).toContain('The org-read log');
  });
});

describe('the bin on the org-read log', () => {
  let built: ReturnType<typeof buildBin>;
  beforeAll(() => {
    built = buildBin();
  });
  afterAll(() => {
    built.remove();
  });
  const run = (args: string[]) => spawnSync(process.execPath, [built.bin, ...args], { encoding: 'utf8' });

  it('exits 0, 1, 2 and 3 as the documents read', () => {
    expect(run([CHECKPOINT, '--keys', KEYS, '--trust-anchor', PIN]).status).toBe(EXIT_OK);
    expect(run([CHECKPOINT, '--keys', KEYS, '--trust-anchor', PIN, '--proof', at('proof.json'), '--leaf', at('entry.json')]).status).toBe(EXIT_OK);
    expect(run([at('org-reads.json'), at('checkpoints.json'), '--keys', KEYS, '--trust-anchor', PIN]).status).toBe(EXIT_OK);
    expect(run([CHECKPOINT, '--keys', KEYS, '--trust-anchor', OTHER_PIN]).status).toBe(EXIT_NOT_ANCHORED);
    expect(run([CHECKPOINT]).status).toBe(EXIT_CANNOT_VERIFY);
    const cp = read('checkpoint.json');
    const failed = run([write('bin-root.json', { ...cp, rootHash: '00'.repeat(32) }), '--keys', KEYS, '-f', 'json']);
    expect(failed.status).toBe(EXIT_VERIFICATION_FAILED);
    expect((JSON.parse(failed.stdout) as { kind: string; verdict: string }).verdict).toBe('failed');
    expect(run(['--help']).stdout).toContain('--require-cosignature');
  });
});
