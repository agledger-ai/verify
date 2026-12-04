import { describe, expect, it, vi } from 'vitest';
import { join } from 'node:path';

/**
 * The org-read log on a host whose OpenSSL FIPS provider refuses Ed25519 at
 * key load: the Server's Ed25519 tree head reads COULD NOT VERIFY (exit 4),
 * never as tamper.
 */
vi.mock('node:crypto', async () => {
  const actual = await vi.importActual<typeof import('node:crypto')>('node:crypto');
  const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
  const refuses = (input: unknown): boolean => {
    const key = input !== null && typeof input === 'object' && 'key' in input ? (input as { key: unknown }).key : input;
    if (key instanceof Uint8Array) return key.length === 44 && Buffer.from(key).subarray(0, 12).equals(ED25519_SPKI_PREFIX);
    return key !== null && typeof key === 'object' && (key as { crv?: string }).crv === 'Ed25519';
  };
  return {
    ...actual,
    default: actual,
    getFips: () => 1,
    createPublicKey: (input: unknown) => {
      if (refuses(input)) throw Object.assign(new Error('error:1E08010C:DECODER routines::unsupported'), { code: 'ERR_OSSL_UNSUPPORTED' });
      return (actual.createPublicKey as (...a: unknown[]) => unknown)(input);
    },
  };
});

const { runCli, EXIT_UNVERIFIABLE } = await import('../src/cli.js');
const FIX = join(import.meta.dirname, 'fixtures', 'read-log');
const PIN = 'sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e';

describe('the org-read log on a host that refuses Ed25519', () => {
  it('reads COULD NOT VERIFY and exits 4, pinned or not', () => {
    for (const pin of [['--trust-anchor', PIN], []]) {
      const r = runCli([join(FIX, 'checkpoint.json'), '--keys', join(FIX, 'verification-keys.json'), ...pin]);
      expect(r.exitCode).toBe(EXIT_UNVERIFIABLE);
      expect(r.stdout).toMatch(/^\[COULD NOT VERIFY\]/);
      const proof = runCli([join(FIX, 'checkpoint.json'), '--keys', join(FIX, 'verification-keys.json'), '--proof', join(FIX, 'proof.json'), '--leaf', join(FIX, 'dump-row.json'), ...pin, '-f', 'json']);
      expect(proof.exitCode).toBe(EXIT_UNVERIFIABLE);
      expect((JSON.parse(proof.stdout) as { verdict: string }).verdict).toBe('unverifiable');
    }
  });
});
