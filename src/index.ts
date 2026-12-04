export {
  loadDump,
  loadCompanions,
  streamVaultEntries,
  readLines,
  DumpReadError,
  BATCH_FILENAMES,
  DEFAULT_FILENAMES,
  streamBatchLeaves,
  HISTORY_SEAL_FILENAMES,
  streamHistorySealLeaves,
} from './loader.js';
export type { DumpFiles } from './loader.js';
export {
  verifyDump,
  verifyVaultChains,
  verifyOrgAdminReadsChains,
  assembleReport,
  walkDumpKeys,
  ACCOUNTED_CHECKPOINT_RUN_CAP,
  MAX_REPORTED_FAILURES,
} from './dump-verifier.js';
export type { DumpKeyTrust, KeyTrustOptions, VaultChainOptions, VerifyDumpOptions } from './dump-verifier.js';
// Streams audit_vault.ndjson instead of materializing it. Prefer this over
// verifyDump(loadDump(dir)) for anything larger than a demo vault.
export { verifyDumpStreaming } from './verify-dir.js';
export { DumpBatches, batchChainKey } from './batches.js';
export type { BatchHeadDump, BatchLeafDump } from './batches.js';
export { DumpHistorySeals } from './history-seals.js';
export type { HistorySealDump, HistorySealLeafDump } from './history-seals.js';
export type {
  AccountedReadLogEntry,
  Dump,
  Failure,
  FailureCode,
  KeyStatementDump,
  SigningKeyDump,
  OrgAdminReadDump,
  OrgAdminReadsCheckpointDump,
  TenantAdminReadsReport,
  VaultChainsReport,
  VaultCheckpointDump,
  VaultEntryDump,
  Verdict,
  VerifyReport,
} from './types.js';
export {
  parseArgs,
  runCli,
  formatDumpReportText,
  formatExportReportText,
  HELP_TEXT,
  EXIT_OK,
  EXIT_VERIFICATION_FAILED,
  EXIT_CANNOT_VERIFY,
} from './cli.js';
export type { CliResult, ParsedArgs, CannotVerifyReport, TextReportOptions } from './cli.js';
export { formatWalkReportText } from './bulk.js';

// Re-export the shared core so a caller that wants the per-record export path
// or the low-level primitives need not add a second dependency.
export {
  verifyAuditExport,
  auditVaultExportKind,
  NOT_A_RECORD_EXPORT,
  verifyBulkExport,
  verifySchemaChainExport,
  schemaCheckpointKey,
  verifyChain,
  buildKeyRegistry,
  buildAgentKeyRegistry,
  buildFederationKeyRegistry,
  canonicalizeJson,
  checkFederationWire,
  extractFederationWire,
  normalizeFederationKey,
  sha256Hex,
  decodeCoseSign1,
  verifyCoseSign1,
  orgReadLeafHash,
  orgReadMerkleRoot,
  verifyOrgReadInclusion,
  computeKeyTrust,
  applyKeyTrust,
  parseTrustAnchors,
  parseDistrustedKeys,
  pinPredatesDetail,
  spkiSha256,
  ACCOUNTED_ENTRY_CODE,
} from '@agledger/verify-core';
export type {
  VerificationKey,
  KeyRegistry,
  NormalizedEntry,
  ChainResult,
  AgentPublicKeyJwk,
  AgentKeyEntry,
  AgentKeyRegistry,
  FederationKeyEntry,
  FederationKeyRegistry,
  FederationWire,
  FederationWireOutcome,
  OptionalCheck,
  CheckApplicability,
  SuppliedKeyEntry,
  AccountedEntry,
  AccountedEntryCode,
  DistrustedKey,
  DistrustSpan,
  KeyTrust,
  KeyTrustNote,
  KeyTrustReport,
  KeyTrustStatus,
  RecordAuditExportInput,
  VerifyExportResult,
  VerifyBulkExportOptions,
  VerifyBulkExportResult,
  VerifySchemaChainExportOptions,
  VerifySchemaChainExportResult,
  ExportChainResult,
  ExportWalkReport,
} from '@agledger/verify-core';
