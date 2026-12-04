/**
 * `--agent-keys` and the offline agent-signature check, on both surfaces.
 *
 * The live fixtures under `fixtures/live-2.0.0/` are unmodified output of a
 * scratch API 2.0.0 instance, driven through its HTTP API and dumped with its
 * own `vault:dump` tool: `export-cert-lifecycle.json` is one record driven end to
 * end by an agent on an ephemeral cert that signed every request body, and
 * `agent-cert-key.json` is the key that agent sent at cert exchange. The dump
 * is a slice of a full vault dump from the same instance, cut to seven whole
 * record chains: that cert-signed lifecycle (6 agent signatures), a lifecycle
 * signed under a second cert whose key was never kept (6), an unsigned API-key
 * lifecycle, a bound delegated create on the kept cert (1), an unbound one on
 * an API key, and a delegation root on the kept cert (1) with the child the
 * second cert delegated under it (1). The same records' exports sit beside
 * the dump. Every run is pinned on that instance's vault key, so a clean run
 * is a trusted PASS.
 */
import { generateKeyPairSync, hash, sign as nodeSign } from 'node:crypto';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { AGENT_SIGNATURE_CONTEXT, ed25519JwkThumbprint, type AgentPublicKeyJwk } from '@agledger/verify-core';
import { EXIT_CANNOT_VERIFY, EXIT_OK, EXIT_VERIFICATION_FAILED, parseArgs, parseFederationKeys, runCli as runCliUnpinned } from '../src/cli.js';
import { verifyDump } from '../src/dump-verifier.js';
import { verifyDumpStreaming } from '../src/verify-dir.js';
import type { VaultEntryDump, VerifyReport } from '../src/types.js';
import { LIVE_DIR, LIVE_PIN, buildVaultEntry, generateKey, pinOf, signingKeyDump } from './fixtures.js';

const LIVE = LIVE_DIR;
const EXPORT = join(LIVE, 'export-cert-lifecycle.json');
const DUMP = join(LIVE, 'dump');
const runCli = (argv: readonly string[]) => runCliUnpinned([...argv, '--trust-anchor', LIVE_PIN]);
const KEY_FILE = join(LIVE, 'agent-cert-key.json');
const keyEntry = JSON.parse(readFileSync(KEY_FILE, 'utf-8')) as {
  publicKeyThumbprint: string;
  publicKeyJwk: AgentPublicKeyJwk;
};
const JWK = keyEntry.publicKeyJwk;

function otherJwk(): AgentPublicKeyJwk {
  const { publicKey } = generateKeyPairSync('ed25519');
  return publicKey.export({ format: 'jwk' }) as AgentPublicKeyJwk;
}

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'agledger-verify-agent-keys-'));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

function writeJson(name: string, value: unknown): string {
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify(value));
  return path;
}

function json<T>(stdout: string): T {
  return JSON.parse(stdout) as T;
}

interface ExportJson {
  valid: boolean;
  optionalChecks: { agent_signature: string };
  agentSignatures: { present: number; verified: number };
  brokenAt?: { code: string };
}

describe('parseArgs --agent-keys', () => {
  it('takes the value as a separate argument or with =', () => {
    expect(parseArgs(['x', '--agent-keys', 'k.json']).agentKeys).toBe('k.json');
    expect(parseArgs(['x', '--agent-keys=k.json']).agentKeys).toBe('k.json');
    expect(parseArgs(['x']).agentKeys).toBeNull();
  });

  it('rejects a missing value', () => {
    expect(() => parseArgs(['x', '--agent-keys'])).toThrow(/--agent-keys requires a value/);
    expect(() => parseArgs(['x', '--agent-keys='])).toThrow(/--agent-keys requires a value/);
  });
});

describe('parseArgs --federation-key', () => {
  it('collects one <hubId>=<key> per flag, separate or with =', () => {
    expect(parseArgs(['x', '--federation-key', 'hub-b=AAA', '--federation-key=hub-c=BBB']).federationKeys).toEqual(['hub-b=AAA', 'hub-c=BBB']);
    expect(parseArgs(['x']).federationKeys).toEqual([]);
  });

  it('rejects a missing value', () => {
    expect(() => parseArgs(['x', '--federation-key'])).toThrow(/--federation-key requires a value/);
    expect(() => parseArgs(['x', '--federation-key='])).toThrow(/--federation-key requires a value/);
  });
});

describe('parseFederationKeys', () => {
  const spki = 'MCowBQYDK2VwAyEA' + 'A'.repeat(43) + '=';
  it('maps hub ids to keys and refuses what is not <hubId>=<federation key>', () => {
    expect(parseFederationKeys(['hub-b=' + spki])).toEqual([{ hubId: 'hub-b', publicKey: spki }]);
    expect(parseFederationKeys(['hub-b'])).toMatch(/Invalid --federation-key "hub-b"/);
    expect(parseFederationKeys(['=' + spki])).toMatch(/Invalid --federation-key/);
    expect(parseFederationKeys(['hub-b=not-a-key'])).toMatch(/hub hub-b: the key is not a federation public key/);
    // A hub named twice pins two keys (a key no succession links to the first).
    expect(parseFederationKeys(['hub-b=' + spki, 'hub-b=' + spki])).toHaveLength(2);
  });

  it('is refused by the CLI before any verification, and an export with no sealed message counts none', () => {
    const bad = runCli([EXPORT, '--federation-key', 'hub-b=nope', '-f', 'json']);
    expect(bad.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(bad.stdout).toContain('not a federation public key');
    const r = runCli([EXPORT, '--federation-key', 'hub-b=' + spki, '-f', 'json']);
    expect(r.exitCode).toBe(EXIT_OK);
    const out = json<ExportJson & { federationWire: { present: number; verified: number; failed: number; afterRetirement: number } }>(r.stdout);
    expect(out.federationWire).toEqual({ present: 0, verified: 0, failed: 0, afterRetirement: 0 });
    expect(r.stdout).not.toContain('peer messages');
    const text = runCli([EXPORT, '--federation-key', 'hub-b=' + spki]);
    expect(text.stdout).toContain('peer messages     : present=0 verified=0 failed=0 (none on the chain)');
  });
});

describe('--federation-key-history', () => {
  // Served by a real Server rotated K1 -> K2 -> K3 (see verify-core's fixture of the same name).
  const HISTORY = fileURLToPath(new URL('./fixtures/federation-key-history/succession.json', import.meta.url));
  const doc = JSON.parse(readFileSync(HISTORY, 'utf8')) as { hubId: string; statements: Array<{ payload: string }> };
  const newest = (JSON.parse(doc.statements[2]!.payload) as { subject: { publicKey: string } }).subject.publicKey;

  it('is trusted from the --federation-key given for its hub, and runs clean on an export with no sealed message', () => {
    const r = runCli([EXPORT, '--federation-key', `${doc.hubId}=${newest}`, '--federation-key-history', HISTORY, '-f', 'json']);
    expect(r.exitCode).toBe(EXIT_OK);
  });

  it('is refused without a --federation-key for its hub, since alone it is the peer\'s word', () => {
    const r = runCli([EXPORT, '--federation-key-history', HISTORY]);
    expect(r.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(r.stderr + r.stdout).toMatch(/no --federation-key names that hub/);
  });

  it('leaves out an altered statement, and is refused when no statement left admits the key you pinned', () => {
    const dir = mkdtempSync(join(tmpdir(), 'fedhist-'));
    const oldest = (JSON.parse(doc.statements[0]!.payload) as { subject: { publicKey: string } }).subject.publicKey;
    // Spoil the subject's signature on each statement named.
    const write = (name: string, statements: number[]) => {
      const altered = structuredClone(doc) as typeof doc & { statements: Array<{ subjectSignature: string }> };
      for (const i of statements) {
        const sig = altered.statements[i]!.subjectSignature;
        altered.statements[i]!.subjectSignature = (sig[0] === '0' ? '1' : '0') + sig.slice(1);
      }
      const path = join(dir, name);
      writeFileSync(path, JSON.stringify(altered));
      return path;
    };
    // The succession K2 -> K3 still verifies, so the pin on K3 is admitted.
    const one = runCli([EXPORT, '--federation-key', `${doc.hubId}=${newest}`, '--federation-key-history', write('one.json', [1])]);
    expect(one.exitCode).toBe(EXIT_OK);
    // K1 rests only on its genesis and the succession it hands over in.
    const both = runCli([EXPORT, '--federation-key', `${doc.hubId}=${oldest}`, '--federation-key-history', write('both.json', [0, 1])]);
    expect(both.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(both.stderr + both.stdout).toMatch(/--federation-key-history: no key pinned for hub .* is a key the history given for it admits.*2 statement\(s\) do not verify and take no part/);
    const stranger = 'MCowBQYDK2VwAyEA' + 'B'.repeat(43) + '=';
    const off = runCli([EXPORT, '--federation-key', `${doc.hubId}=${stranger}`, '--federation-key-history', HISTORY]);
    expect(off.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(off.stderr + off.stdout).toMatch(/no key pinned for hub .* is a key the history given for it admits/);
    rmSync(dir, { recursive: true, force: true });
  });

  it('takes a second --federation-key the history does not list, in either order', () => {
    const stranger = 'MCowBQYDK2VwAyEA' + 'B'.repeat(43) + '=';
    for (const keys of [[stranger, newest], [newest, stranger]]) {
      const argv = [EXPORT, ...keys.flatMap((k) => ['--federation-key', `${doc.hubId}=${k}`]), '--federation-key-history', HISTORY];
      expect(runCli(argv).exitCode).toBe(EXIT_OK);
    }
  });
});

describe('the live key fixture', () => {
  it('is the key the cert-signed entries name by thumbprint', () => {
    expect(ed25519JwkThumbprint(JWK)).toBe(keyEntry.publicKeyThumbprint);
  });
});

describe('--agent-keys on an /audit-export file', () => {
  it('re-verifies every agent signature on the live cert lifecycle', () => {
    const r = runCli([EXPORT, '--agent-keys', KEY_FILE, '-f', 'json']);
    expect(r.exitCode).toBe(EXIT_OK);
    const out = json<ExportJson>(r.stdout);
    expect(out.valid).toBe(true);
    expect(out.optionalChecks.agent_signature).toBe('applied');
    expect(out.agentSignatures).toEqual({ present: 6, verified: 6 });
  });

  it.each([
    ['a bound delegated create on the kept cert', 'export-delegated-bound.json', { present: 1, verified: 1 }],
    ['an unbound delegated create on an API key', 'export-delegated-unbound.json', { present: 0, verified: 0 }],
    ['a delegation root opened on the kept cert', 'export-delegation-parent.json', { present: 1, verified: 1 }],
    ['the child the second cert delegated under it', 'export-delegation-child.json', { present: 1, verified: 0 }],
  ])('verifies %s, checking only what the kept key signed', (_label, file, signatures) => {
    const r = runCli([join(LIVE, file), '--agent-keys', KEY_FILE, '-f', 'json']);
    expect(r.exitCode).toBe(EXIT_OK);
    const out = json<ExportJson>(r.stdout);
    expect(out.valid).toBe(true);
    expect(out.agentSignatures).toEqual(signatures);
  });

  it('says so in the text report', () => {
    const r = runCli([EXPORT, '--agent-keys', KEY_FILE]);
    expect(r.exitCode).toBe(EXIT_OK);
    expect(r.stdout).toContain('agent signatures  : present=6 verified=6 (all re-verified against the supplied keys)');
  });

  it('without keys reports the check as not run and changes no verdict', () => {
    const r = runCli([EXPORT, '-f', 'json']);
    expect(r.exitCode).toBe(EXIT_OK);
    const out = json<ExportJson>(r.stdout);
    expect(out.optionalChecks.agent_signature).toBe('skipped_no_input');
    expect(out.agentSignatures).toEqual({ present: 6, verified: 0 });
    expect(runCli([EXPORT]).stdout).toContain('present=6 verified=0 (NOT verified: pass --agent-keys');
  });

  it.each([
    ['a bare JWK', () => JWK],
    ['a list of JWKs', () => [otherJwk(), JWK]],
    ['a {keys:[...]} JWK Set', () => ({ keys: [JWK, otherJwk()] })],
    ['a {publicKeyJwk} entry', () => keyEntry],
    ['a list of {publicKeyJwk} entries', () => [{ publicKeyJwk: otherJwk() }, keyEntry]],
    ['a JWK Set of {publicKeyJwk} entries', () => ({ keys: [keyEntry] })],
  ])('accepts %s', (_label, shape) => {
    const r = runCli([EXPORT, '--agent-keys', writeJson('keys.json', shape()), '-f', 'json']);
    expect(r.exitCode).toBe(EXIT_OK);
    expect(json<ExportJson>(r.stdout).agentSignatures).toEqual({ present: 6, verified: 6 });
  });

  it('a key for some other cert matches nothing and checks nothing', () => {
    const r = runCli([EXPORT, '--agent-keys', writeJson('keys.json', [otherJwk()]), '-f', 'json']);
    expect(r.exitCode).toBe(EXIT_OK);
    const out = json<ExportJson>(r.stdout);
    expect(out.optionalChecks.agent_signature).toBe('skipped_no_input');
    expect(out.agentSignatures).toEqual({ present: 6, verified: 0 });
  });

  it('says the supplied keys matched nothing, rather than asking for --agent-keys', () => {
    const r = runCli([EXPORT, '--agent-keys', writeJson('keys.json', [otherJwk()])]);
    expect(r.exitCode).toBe(EXIT_OK);
    expect(r.stdout).toContain(
      'agent signatures  : present=6 verified=0 (NOT verified: none of the supplied keys matches the cert thumbprint',
    );
    expect(r.stdout).not.toContain('pass --agent-keys');
  });
});

describe('the agent-signature line never reads as covering unverified signatures', () => {
  // Every PASS text report on a chain carrying agent signatures either says
  // all were re-verified or says NOT verified.
  it.each([
    ['export, no keys', () => [EXPORT]],
    ['export, unmatched key', () => [EXPORT, '--agent-keys', writeJson('k.json', otherJwk())]],
    ['dump, no keys', () => [DUMP]],
    ['dump, unmatched key', () => [DUMP, '--agent-keys', writeJson('k.json', otherJwk())]],
    ['dump, partial key set', () => [DUMP, '--agent-keys', KEY_FILE]],
  ])('%s', (_label, argv) => {
    const r = runCli(argv());
    expect(r.stdout.startsWith('[PASS]')).toBe(true);
    const line = r.stdout.split('\n').find((l) => /agent sig/.test(l))!;
    expect(line).toMatch(/NOT verified/);
    expect(line).not.toMatch(/all re-verified/);
  });

  it('dump, unmatched key names the mismatch', () => {
    const r = runCli([DUMP, '--agent-keys', writeJson('k.json', otherJwk())]);
    expect(r.stdout).toContain('agent sigs  : present=15 verified=0 (NOT verified: none of the supplied keys matches');
  });
});

describe('a malformed --agent-keys file is a usage error, in both modes', () => {
  const cases: Array<[string, () => string, RegExp]> = [
    ['a missing file', () => join(dir, 'nope.json'), /Cannot read --agent-keys file .*nope\.json/],
    [
      'invalid JSON',
      () => {
        const p = join(dir, 'bad.json');
        writeFileSync(p, '{not json');
        return p;
      },
      /Cannot read --agent-keys file/,
    ],
    ['an empty list', () => writeJson('empty.json', []), /holds no keys/],
    ['an empty JWK Set', () => writeJson('empty-set.json', { keys: [] }), /holds no keys/],
    [
      'a JWK that is not an agent cert key',
      () => writeJson('ec.json', [JWK, { kty: 'EC', crv: 'P-256', x: 'a', y: 'b' }]),
      /entry 1 is not an agent cert key JWK/,
    ],
    ['an SPKI string', () => writeJson('spki.json', ['MCowBQYDK2VwAyEA']), /entry 0 is not an agent cert key JWK/],
    ['a short x', () => writeJson('short.json', { ...JWK, x: 'AAAA' }), /entry 0 is not an agent cert key JWK/],
  ];

  for (const target of [EXPORT, DUMP]) {
    const mode = target === DUMP ? 'dump' : 'export';
    it.each(cases)(`${mode}: %s`, (_label, file, message) => {
      const path = file();
      const text = runCli([target, '--agent-keys', path]);
      expect(text.exitCode).toBe(EXIT_CANNOT_VERIFY);
      expect(text.stdout).toBe('');
      expect(text.stderr).toMatch(message);

      const machine = runCli([target, '--agent-keys', path, '-f', 'json']);
      expect(machine.exitCode).toBe(EXIT_CANNOT_VERIFY);
      const body = json<{ ok: boolean; error: { kind: string; message: string } }>(machine.stdout);
      expect(body.ok).toBe(false);
      expect(body.error.kind).toBe('input');
      expect(body.error.message).toMatch(message);
    });
  }
});

describe('--agent-keys on a dump directory', () => {
  it('is accepted, unlike the export-only key-policy flags', () => {
    expect(runCli([DUMP, '--agent-keys', KEY_FILE]).exitCode).toBe(EXIT_OK);
    expect(runCli([DUMP, '--keys', KEY_FILE]).exitCode).toBe(EXIT_CANNOT_VERIFY);
  });

  it('re-verifies the signatures under the supplied cert and leaves the others unchecked', () => {
    const r = runCli([DUMP, '--agent-keys', KEY_FILE, '-f', 'json']);
    expect(r.exitCode).toBe(EXIT_OK);
    const report = json<VerifyReport>(r.stdout);
    expect(report.ok).toBe(true);
    expect(report.vault.entryCount).toBe(31);
    expect(report.vault.optionalChecks).toEqual({
      payload_binding: 'applied',
      oidc_actor: 'applied',
      actor_attribution: 'applied',
      key_temporal: 'applied',
      agent_signature: 'applied',
      key_anchoring: 'applied',
      federation_wire: 'skipped_no_input',
      evidence_binding: 'skipped_no_input',
      history_seal: 'skipped_no_input',
    });
    expect(report.vault.agentSignatures).toEqual({ present: 15, verified: 8 });
  });

  it('says which signatures were checked in the text report', () => {
    const r = runCli([DUMP, '--agent-keys', KEY_FILE]);
    expect(r.stdout).toContain('agent sigs  : present=15 verified=8 (7 NOT verified: no key for their cert');
    expect(runCli([DUMP]).stdout).toContain('agent sigs  : present=15 verified=0 (NOT verified: pass --agent-keys');
  });

  it('without keys reports the check as not run and changes no verdict', () => {
    const report = verifyDumpStreaming(DUMP, undefined, { trustAnchors: [LIVE_PIN] });
    expect(report.ok).toBe(true);
    expect(report.vault.optionalChecks.agent_signature).toBe('skipped_no_input');
    expect(report.vault.agentSignatures).toEqual({ present: 15, verified: 0 });
  });

  it('the library entry point takes the keys directly', () => {
    const report = verifyDumpStreaming(DUMP, undefined, { agentKeys: [JWK] });
    expect(report.vault.agentSignatures).toEqual({ present: 15, verified: 8 });
  });

  it('the library entry point takes a key wrapped as an agent records it, { certId, publicKeyJwk }', () => {
    const wrapped = { certId: 'cert-1', publicKeyJwk: JWK };
    expect(verifyDumpStreaming(DUMP, undefined, { agentKeys: [wrapped] }).vault.agentSignatures).toEqual({ present: 15, verified: 8 });
    expect(verifyDumpStreaming(DUMP, undefined, { agentKeys: [{ publicKeyJwk: otherJwk() }, keyEntry] }).vault.agentSignatures)
      .toEqual({ present: 15, verified: 8 });
  });
});

function readSlice(): VaultEntryDump[] {
  return readFileSync(join(DUMP, 'audit_vault.ndjson'), 'utf-8')
    .trim()
    .split('\n')
    .map((l) => JSON.parse(l) as VaultEntryDump);
}

function writeSlice(rows: readonly VaultEntryDump[]): string {
  const out = join(dir, 'dump');
  cpSync(DUMP, out, { recursive: true });
  writeFileSync(join(out, 'audit_vault.ndjson'), rows.map((r) => JSON.stringify(r)).join('\n') + '\n');
  return out;
}

describe('a row copy of on_behalf_of must equal what the entry signed (live dump)', () => {
  // The cert-signed create: its signed predicate carries on_behalf_of, and the
  // Server does not copy it onto the row payload.
  const kept = (JSON.parse(readFileSync(EXPORT, 'utf-8')) as { recordId: string }).recordId;
  const target = (r: VaultEntryDump): boolean => r.record_id === kept && r.chain_position === 1;

  it('the unmodified slice has no row copy and verifies', () => {
    const rows = readSlice();
    expect(rows.filter((r) => r.payload && 'on_behalf_of' in r.payload)).toHaveLength(0);
    expect(runCli([writeSlice(rows)]).exitCode).toBe(EXIT_OK);
  });

  it('a row on_behalf_of that differs from the signed one fails CHAIN_PAYLOAD_BINDING_MISMATCH', () => {
    const rows = readSlice();
    const row = rows.find(target)!;
    row.payload = {
      ...row.payload,
      on_behalf_of: { validated: true, oidc: { iss: 'https://idp.attacker.test', sub: 'someone-else' } },
    };
    const r = runCli([writeSlice(rows), '-f', 'json']);
    expect(r.exitCode).toBe(EXIT_VERIFICATION_FAILED);
    const report = json<VerifyReport>(r.stdout);
    expect(report.vault.failureCount).toBe(1);
    expect(report.vault.failures[0]).toMatchObject({
      code: 'CHAIN_PAYLOAD_BINDING_MISMATCH',
      scopeId: kept,
      position: 1,
    });
  });

  it('a malformed traceparent row copy is dropped by the Server, so it does not bind', () => {
    const rows = readSlice();
    const row = rows.find(target)!;
    row.payload = { ...row.payload, traceparent: 'not-a-traceparent' };
    expect(runCli([writeSlice(rows)]).exitCode).toBe(EXIT_OK);
  });

  it('a well-formed traceparent the entry never signed fails CHAIN_PAYLOAD_BINDING_MISMATCH', () => {
    const rows = readSlice();
    const row = rows.find(target)!;
    row.payload = { ...row.payload, traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01' };
    const report = verifyDumpStreaming(writeSlice(rows));
    expect(report.ok).toBe(false);
    expect(report.vault.failures[0]?.code).toBe('CHAIN_PAYLOAD_BINDING_MISMATCH');
  });
});

describe('a sealed agent signature that does not verify fails the dump', () => {
  // Synthetic, because a live entry cannot carry a bad agent signature without
  // also breaking its envelope signature: the vault key here is ours.
  function agentSigned(opts: { badSignature: boolean }) {
    const vaultKey = generateKey();
    const agent = generateKeyPairSync('ed25519');
    const jwk = agent.publicKey.export({ format: 'jwk' }) as AgentPublicKeyJwk;
    const contentHash = hash('sha256', '{"type":"example"}', 'hex');
    const signed = opts.badSignature ? hash('sha256', 'a different body', 'hex') : contentHash;
    const signature = nodeSign(null, Buffer.from(`${AGENT_SIGNATURE_CONTEXT}${signed}`), agent.privateKey).toString(
      'base64',
    );
    const entry = buildVaultEntry({
      recordId: 'record-agent-signed',
      position: 1,
      previousHash: null,
      entryType: 'RECORD_CREATED',
      payload: { kind: 'create' },
      key: vaultKey,
      onBehalfOf: {
        validated: true,
        cert: { id: 'cert-1', thumbprint: ed25519JwkThumbprint(jwk) },
        agent_signature: { alg: 'EdDSA', signature, content_hash: `sha256:${contentHash}` },
      },
    });
    const dump = {
      vaultEntries: [entry],
      vaultCheckpoints: [],
      signingKeys: [signingKeyDump(vaultKey)],
      keyStatements: [],
      orgAdminReads: [],
      orgAdminReadsCheckpoints: [],
    };
    return { dump, jwk, trustAnchors: [pinOf(vaultKey)] };
  }

  it('a good one verifies', () => {
    const { dump, jwk, trustAnchors } = agentSigned({ badSignature: false });
    const report = verifyDump(dump, { agentKeys: [jwk], trustAnchors });
    expect(report.ok).toBe(true);
    expect(report.vault.agentSignatures).toEqual({ present: 1, verified: 1 });
  });

  it('a bad one fails CHAIN_AGENT_SIGNATURE_INVALID only when its key is supplied', () => {
    const { dump, jwk, trustAnchors } = agentSigned({ badSignature: true });
    expect(verifyDump(dump, { trustAnchors }).ok).toBe(true);
    const report = verifyDump(dump, { agentKeys: [jwk], trustAnchors });
    expect(report.ok).toBe(false);
    expect(report.vault.optionalChecks.agent_signature).toBe('applied');
    expect(report.vault.agentSignatures).toEqual({ present: 1, verified: 0 });
    expect(report.vault.failures[0]?.code).toBe('CHAIN_AGENT_SIGNATURE_INVALID');
  });
});
