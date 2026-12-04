import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';

const ROOT = dirname(import.meta.dirname);

/**
 * The bin beside a dist/ compiled here from src, in a directory of its own
 * inside the package so @agledger/verify-core resolves. A test that spawns it
 * runs this source whether or not dist/ is built or current.
 */
export function buildBin(): { bin: string; remove: () => void } {
  const build = mkdtempSync(join(ROOT, '.test-bin-'));
  execFileSync(process.execPath, [join(ROOT, 'node_modules', 'typescript', 'bin', 'tsc'), '-p', join(ROOT, 'tsconfig.json'), '--outDir', join(build, 'dist')]);
  mkdirSync(join(build, 'bin'));
  copyFileSync(join(ROOT, 'bin', 'agledger-verify.mjs'), join(build, 'bin', 'agledger-verify.mjs'));
  return { bin: join(build, 'bin', 'agledger-verify.mjs'), remove: () => rmSync(build, { recursive: true, force: true }) };
}
