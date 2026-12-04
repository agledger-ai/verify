/**
 * A page of the Server's cross-record exports is refused by name: no verdict,
 * exit 2, the sentence verify-core gives for it, and no help text.
 */
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { NOT_A_RECORD_EXPORT } from '@agledger/verify-core';
import { EXIT_CANNOT_VERIFY, HELP_TEXT, runCli } from '../src/cli.js';

// The page shapes of GET /v1/audit-vault/export and GET /v1/audit-vault/schema-chain/export.
const entry = { position: 1, entryType: 'RECORD_CREATED', payload: {}, payloadHash: 'a'.repeat(64), previousHash: null };
const exportMetadata = { orgId: 'org-1', exportedAt: '2026-12-01T00:00:00.000Z', totalEntries: 1, exportFormatVersion: '1.0' };
const verificationGuide = { algorithm: 'SHA-256', description: 'Recompute each payload hash.' };
const BULK = {
  data: [entry],
  exportMetadata,
  chainMetadata: { firstPosition: 1, lastPosition: 1, hashChainValid: true },
  verificationGuide,
  hasMore: false,
};
const SCHEMA_CHAIN = {
  data: [entry],
  exportMetadata,
  chainMetadata: { chain: 'schema-registry', orgId: 'org-1', checkpointKey: 'schema-registry:org-1', firstPosition: 1, lastPosition: 1, totalEntries: 1 },
  verificationGuide,
  hasMore: false,
};

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'agledger-verify-page-'));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

function write(name: string, value: unknown): string {
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify(value));
  return path;
}

describe.each([
  ['bulk', BULK],
  ['schema-chain', SCHEMA_CHAIN],
] as const)('a %s export page', (kind, page) => {
  it('is refused by name in text, with no verdict and no help text', () => {
    const file = write(`${kind}.json`, page);
    const r = runCli([file]);
    expect(r.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(r.stdout).toBe('');
    expect(r.stderr).toBe(`${file}: ${NOT_A_RECORD_EXPORT[kind]}\n`);
    expect(r.stderr).not.toContain('Usage:');
    expect(r.stderr).not.toContain('CHAIN_EMPTY');
  });

  it('is refused by name as JSON under --report-format json', () => {
    const file = write(`${kind}.json`, page);
    const r = runCli([file, '--report-format', 'json']);
    expect(r.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(r.stderr).toBe('');
    expect(JSON.parse(r.stdout)).toEqual({ ok: false, error: { kind: 'input', message: `${file}: ${NOT_A_RECORD_EXPORT[kind]}` } });
  });
});

describe('a JSON file that is no export at all', () => {
  it('points at --help in one line rather than printing it, in text and as JSON', () => {
    const file = write('random.json', { hello: 'world' });
    const r = runCli([file]);
    expect(r.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect(r.stderr).toBe(
      `${file} is neither a dump directory nor an /audit-export JSON document (expected exportMetadata + entries). Run agledger-verify --help for usage.\n`,
    );
    expect(r.stderr).not.toContain(HELP_TEXT);
    const j = runCli([file, '-f', 'json']);
    expect(j.exitCode).toBe(EXIT_CANNOT_VERIFY);
    expect((JSON.parse(j.stdout) as { error: { message: string } }).error.message).toContain('is neither a dump directory');
  });
});
