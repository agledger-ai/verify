/**
 * NDJSON dump-dir loader. Reads the six expected files and returns a typed
 * Dump. Missing files produce an explicit error rather than a silent empty
 * array, because a verifier that reports OK on a half-empty dump is the wrong
 * default.
 *
 * The loader does NOT validate row shapes beyond what's needed to walk them:
 * the verifier itself catches semantic problems. Schema-level pickiness here
 * would just duplicate what the chain checks already do.
 *
 * **Nothing here reads a file into a single string.** Node caps a string at
 * ~512 MB (0x1fffffe8 characters) and a real vault can pass that, where
 * reading the file whole fails with a raw
 * `Cannot create a string longer than 0x1fffffe8 characters`.
 * Every file is read through `readLines`, a chunked sync reader
 * that yields one line at a time, so file size is bounded only by disk.
 *
 * `loadDump` still materializes every row, so it is bounded by heap rather than
 * by the string cap. Use `streamVaultEntries` (and `verifyDumpStreaming`, which
 * the CLI uses) when the vault is large: that path holds one chain group at a
 * time.
 */
import { closeSync, existsSync, openSync, readSync } from 'node:fs';
import { StringDecoder } from 'node:string_decoder';
import { join } from 'node:path';
import type { BatchHeadDump, BatchLeafDump } from './batches.js';
import type { HistorySealDump, HistorySealLeafDump } from './history-seals.js';
import type {
  Dump,
  KeyStatementDump,
  SigningKeyDump,
  OrgAdminReadDump,
  OrgAdminReadsCheckpointDump,
  VaultCheckpointDump,
  VaultEntryDump,
} from './types.js';

export interface DumpFiles {
  /** Required. */
  vaultEntries: string;
  /** Required (may contain zero rows on a fresh install). */
  vaultCheckpoints: string;
  /** Required. */
  signingKeys: string;
  /** Required (API 2.0 dumps always write it; the trust walk reads it). */
  keyStatements: string;
  /** Required (zero rows on an org with no admin cross-party reads). */
  orgAdminReads: string;
  /** Required. */
  orgAdminReadsCheckpoints: string;
  /**
   * Read when present: the signed batch heads of a Server on the batched
   * signing cadence. Defaults to `vault_batch_heads.ndjson`.
   */
  batchHeads?: string;
  /**
   * Read when present: one leaf, with its inclusion path, per batched entry
   * in the dump. Defaults to `vault_batch_leaves.ndjson`.
   */
  batchLeaves?: string;
  /**
   * Read when present: the history seals an ML-DSA key signed at the
   * retirement of each classical vault key. Defaults to
   * `vault_history_seals.ndjson`.
   */
  historySeals?: string;
  /**
   * Read when present: one leaf, with its inclusion path, per chain in the
   * dump per seal. Defaults to `vault_history_seal_leaves.ndjson`.
   */
  historySealLeaves?: string;
}

export const DEFAULT_FILENAMES: DumpFiles = {
  vaultEntries: 'audit_vault.ndjson',
  vaultCheckpoints: 'vault_checkpoints.ndjson',
  signingKeys: 'vault_signing_keys.ndjson',
  keyStatements: 'vault_key_statements.ndjson',
  orgAdminReads: 'org_admin_reads.ndjson',
  orgAdminReadsCheckpoints: 'org_admin_reads_checkpoints.ndjson',
};

/**
 * The two files only a Server on the batched signing cadence writes. Kept out
 * of `DEFAULT_FILENAMES`, which lists the files every dump has.
 */
export const BATCH_FILENAMES = {
  batchHeads: 'vault_batch_heads.ndjson',
  batchLeaves: 'vault_batch_leaves.ndjson',
} as const;

/**
 * The two files a Server writes once it has retired a classical vault key
 * from a process that signs with ML-DSA. Kept out of `DEFAULT_FILENAMES`,
 * which lists the files every dump has.
 */
export const HISTORY_SEAL_FILENAMES = {
  historySeals: 'vault_history_seals.ndjson',
  historySealLeaves: 'vault_history_seal_leaves.ndjson',
} as const;

/**
 * Raised when a dump cannot be read or parsed at all, as opposed to a dump that
 * reads fine and fails verification. The CLI maps this to its own exit code so
 * an audit gate wired to "nonzero means the chain is broken" cannot mistake an
 * unreadable dump for a tamper alarm.
 */
export class DumpReadError extends Error {
  override readonly name = 'DumpReadError';
}

/** Read granularity. Large enough that a 1 GB file costs ~1k syscalls, small
 *  enough that the buffer is irrelevant next to the parsed rows. */
const CHUNK_BYTES = 1 << 20;

/**
 * Yield `[line, lineNumber]` for each non-blank line of an NDJSON file, reading
 * in fixed-size chunks. Sync on purpose: keeping the whole call path synchronous
 * means `runCli` and `loadDump` keep their published signatures, so lifting the
 * size ceiling is not a breaking API change.
 *
 * `lineNumber` counts physical lines from 1, including the blank ones that are
 * skipped, so a parse error points at the line a text editor would show.
 */
export function* readLines(path: string): Generator<[string, number]> {
  let fd: number;
  try {
    fd = openSync(path, 'r');
  } catch (err) {
    const code = (err as { code?: string }).code;
    if (code === 'ENOENT') {
      throw new DumpReadError(`Required dump file not found: ${path}`);
    }
    throw new DumpReadError(`Cannot read ${path}: ${(err as Error).message}`);
  }
  try {
    const buf = Buffer.allocUnsafe(CHUNK_BYTES);
    const decoder = new StringDecoder('utf8');
    let pending = '';
    let lineNumber = 0;
    for (;;) {
      const bytes = readSync(fd, buf, 0, CHUNK_BYTES, null);
      if (bytes === 0) break;
      pending += decoder.write(buf.subarray(0, bytes));
      // Walk the buffered text with an index rather than re-slicing `pending`
      // once per line: repeated prefix slicing is quadratic, and on a 1 GB file
      // that is the difference between seconds and many minutes.
      let start = 0;
      let nl = pending.indexOf('\n', start);
      while (nl !== -1) {
        const line = pending.slice(start, nl);
        start = nl + 1;
        lineNumber++;
        if (line.trim().length > 0) yield [line, lineNumber];
        nl = pending.indexOf('\n', start);
      }
      if (start > 0) pending = pending.slice(start);
    }
    pending += decoder.end();
    if (pending.trim().length > 0) {
      lineNumber++;
      yield [pending, lineNumber];
    }
  } finally {
    closeSync(fd);
  }
}

function parseLine<T>(line: string, lineNumber: number, path: string): T {
  try {
    return JSON.parse(line) as T;
  } catch (err) {
    throw new DumpReadError(
      `Invalid JSON on line ${lineNumber} of ${path}: ${(err as Error).message}`,
    );
  }
}

function readNdjson<T>(path: string): T[] {
  const out: T[] = [];
  for (const [line, lineNumber] of readLines(path)) {
    out.push(parseLine<T>(line, lineNumber, path));
  }
  return out;
}

/**
 * Stream `audit_vault.ndjson` one parsed row at a time. Nothing accumulates
 * here; the consumer decides what to hold. Paired with `verifyVaultChains`,
 * which closes each chain group as soon as the dump moves past it.
 */
export function* streamVaultEntries(
  dumpDir: string,
  filenames: DumpFiles = DEFAULT_FILENAMES,
): Generator<VaultEntryDump> {
  const path = join(dumpDir, filenames.vaultEntries);
  for (const [line, lineNumber] of readLines(path)) {
    yield parseLine<VaultEntryDump>(line, lineNumber, path);
  }
}

/** The path of a file a dump may leave out, or null when the dump has none. */
function optionalFile(dumpDir: string, name: string): string | null {
  const path = join(dumpDir, name);
  return existsSync(path) ? path : null;
}

/**
 * Stream `vault_batch_leaves.ndjson` one parsed row at a time, or nothing
 * when the dump has no such file (a Server that signs every entry itself).
 */
export function* streamBatchLeaves(
  dumpDir: string,
  filenames: DumpFiles = DEFAULT_FILENAMES,
): Generator<BatchLeafDump> {
  const path = optionalFile(dumpDir, filenames.batchLeaves ?? BATCH_FILENAMES.batchLeaves);
  if (path === null) return;
  for (const [line, lineNumber] of readLines(path)) {
    yield parseLine<BatchLeafDump>(line, lineNumber, path);
  }
}

/**
 * Stream `vault_history_seal_leaves.ndjson` one parsed row at a time, or
 * nothing when the dump has no such file.
 */
export function* streamHistorySealLeaves(
  dumpDir: string,
  filenames: DumpFiles = DEFAULT_FILENAMES,
): Generator<HistorySealLeafDump> {
  const path = optionalFile(dumpDir, filenames.historySealLeaves ?? HISTORY_SEAL_FILENAMES.historySealLeaves);
  if (path === null) return;
  for (const [line, lineNumber] of readLines(path)) {
    yield parseLine<HistorySealLeafDump>(line, lineNumber, path);
  }
}

/**
 * Load every companion file except the vault entries and the batch and
 * history-seal leaves. Each is bounded by
 * something small (checkpoint interval, key rotations and their statements,
 * admin cross-party reads), and the checkpoint, Merkle and trust passes need
 * them all in memory anyway.
 */
export function loadCompanions(
  dumpDir: string,
  filenames: DumpFiles = DEFAULT_FILENAMES,
): Omit<Dump, 'vaultEntries' | 'batchLeaves' | 'historySealLeaves'> {
  const batchHeads = optionalFile(dumpDir, filenames.batchHeads ?? BATCH_FILENAMES.batchHeads);
  const historySeals = optionalFile(dumpDir, filenames.historySeals ?? HISTORY_SEAL_FILENAMES.historySeals);
  return {
    batchHeads: batchHeads === null ? [] : readNdjson<BatchHeadDump>(batchHeads),
    historySeals: historySeals === null ? [] : readNdjson<HistorySealDump>(historySeals),
    vaultCheckpoints: readNdjson<VaultCheckpointDump>(join(dumpDir, filenames.vaultCheckpoints)),
    signingKeys: readNdjson<SigningKeyDump>(join(dumpDir, filenames.signingKeys)),
    keyStatements: readNdjson<KeyStatementDump>(join(dumpDir, filenames.keyStatements)),
    orgAdminReads: readNdjson<OrgAdminReadDump>(join(dumpDir, filenames.orgAdminReads)),
    orgAdminReadsCheckpoints: readNdjson<OrgAdminReadsCheckpointDump>(
      join(dumpDir, filenames.orgAdminReadsCheckpoints),
    ),
  };
}

export function loadDump(dumpDir: string, filenames: DumpFiles = DEFAULT_FILENAMES): Dump {
  return {
    vaultEntries: readNdjson<VaultEntryDump>(join(dumpDir, filenames.vaultEntries)),
    ...loadCompanions(dumpDir, filenames),
    batchLeaves: [...streamBatchLeaves(dumpDir, filenames)],
    historySealLeaves: [...streamHistorySealLeaves(dumpDir, filenames)],
  };
}
