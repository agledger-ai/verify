# Changelog

All notable changes to `@agledger/verify` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [3.1.0] - 2026-12-24

Reads the exports and dumps of AGLedger Server 4.2.0. A permit's entries appear only in the output of a 4.2.0 Server; everything else verifies as under 3.0.1.

### Added

- A permit's audit export is reported with the permit's evidence after the chain result: the action digest, who asked, who decided and when, each use of the approval, and the named checks `GET /v1/records/{id}/permit-evidence` runs, computed offline from the signed entries. `--report-format json` carries it as `permit`. A failed check reads `[FAIL]` (`verdict: "failed"`, `valid: false`, exit `1`), on a chain whose signatures verify under the pin too. A pin that is not met exits `3` with `permit.overall: "unproven"`. `permit.status` is given when the export meets the `--expected-entry-count` you give, or an entry ended the permit (a denial, a revocation, an expiry or its last redemption); `permit.lastEntryStatus` is what the last entry held sets. Both are read from a chain that verifies and are `null` on one that does not.

### Fixed

- A dump's read-log rows are held to everything their envelopes sign. A leaf row whose `caller_key_id`, `filter_applied`, `read_context`, `export_batch_id` or `org_id` was edited after the leaf was signed verified as genuine, because only the position, the previous hash and the record id were compared; so did a tree head row whose `org_id` or `log_id` named another log. Each now fails `TENANT_READ_CLAIM_MISMATCH` or `TENANT_CHECKPOINT_CLAIM_MISMATCH`, naming the signed value and the row's. A leaf an agent wrote signs the agent as its owner, and is held to its key, filter and context.

### Changed

- The entry-count line under a signed checkpoint reads the checkpoint as a floor: `at least N, held by the signed checkpoint at position N`, with the entries here newer than it, and says entries written after the last one are not ruled out. When the export's checkpoint failed, the line says so in place of `no signed checkpoint here holds the count`.
- npm keywords. `--help` lists every cause of exit 3, with a chain whose entries all still wait for their batch head among them, and the README names `CHAIN_KEY_NOT_YET_ACTIVE` and the 1000-entry cap on failure lists.
- `cborg` is pinned at 7.0.2, which carries the same code as 7.0.1.

## [3.0.1] - 2026-12-16

### Changed

- `cborg` is pinned at 7.0.1, which carries the same code as 7.0.0.

## [3.0.0] - 2026-12-05

Reads the exports and dumps of AGLedger Server 4.0.0. An embedded checkpoint and an announced issuer change appear only in a 4.0.0 Server's output; exports and dumps from a Server 2.0 or later verify as before.

### Added

- **Walks of the bulk and schema-chain exports.** `agledger-verify` takes the page files of a walk of `GET /v1/audit-vault/export` or `GET /v1/audit-vault/schema-chain/export`, JSON or NDJSON, or the directory that holds them, in any order, and verifies every chain through verify-core's `verifyBulkExport` and `verifySchemaChainExport` (re-exported here with `schemaCheckpointKey`). Each chain is verified as a per-record export of its entries would be. A chain held only in part (from a later position, in a walk that stops early, or under a `to` bound) reads VERIFIED, NOT ANCHORED at best, exit `3` under a `--trust-anchor`, and the report lists each with why. Bytes that differ between pages under one id fail `EXPORT_PAGE_CONFLICT`. A batched entry served without a proof is judged against its own page's read time (`exportMetadata.exportDate`), and `--as-of` dates the pages that state none (a Server before 4.0.0 serves those); the report's `read time` line and `readTime` say which source dated the walk and each chain, `--expected-entry-count` holds a schema-chain walk, and the key-policy flags apply as on an `/audit-export`. A walk that holds no entries exits `2` with the code `EMPTY_WALK` (JSON `error.code`). Text and `--report-format json` reports name whether the walk ends at a null `nextCursor`, every chain's extent and verdict, the findings on the pages, and the Server's own statements beside the verdict. Several positional targets are now the pages of one walk; a run given several record exports or dumps, or a mix, exits `2` naming every target it refuses, and a run with targets that do not exist exits `2` naming every one of them ("Cannot read 2 of the 2 targets").
- **Walk order and completeness come from verify-core.** The pages are put in walk order inside verify-core, by the cursor each page states it was requested with (`exportMetadata.cursor`, Server 4.0.0) when every page states one, else by what they hold; the JSON report's `files` lists the files in that order. The `walk` line says whether the walk ends at a null `nextCursor` and holds together up to it, lists each reason it does not (among them a first page requested with a cursor, or a page requested with another cursor than the page before it ends at), and such a walk reads VERIFIED, NOT ANCHORED at best whatever holds its chains. The cursors are unsigned, and the line names what else shows a removed page: a chain that starts above position 1, a gap inside a chain, or a `--checkpoints` listing or `--anchor-doc` document of a chain the walk holds no entry of.
- **The chain set of a bulk walk.** A listed checkpoint or anchor document of a chain the walk holds no entry of is held to the walk's query (`chain set` line, `chainSet` in JSON): inside it and signed before the read, it fails `CHECKPOINT_ROW_MISSING` or `ANCHOR_CHAIN_CUT`; outside it (a schema chain, another record under a `recordId` filter, the platform-ops chain on an org admin's walk) it is not compared, so a filtered walk given the full listing reads as the chains it holds; one the walk cannot place either way (an `agentId` or `from` filter leaves every chain so, the platform-ops chain included) holds it at VERIFIED, NOT ANCHORED. A listed checkpoint is named in the report by the `--checkpoints` file it came from.
- **`not anchored because`.** A dump, export or walk that would read trusted with nothing failed reads VERIFIED, NOT ANCHORED (exit `3` under a pin) when something given cannot be judged without more input, and the report lists each reason with its sentence (JSON `capped`, with `reason` and `detail`): `walk_not_read_to_end`, `chain_set_undecided`, or `read_time_not_given`, an anchor or listed checkpoint above the last entry held with no `--as-of`. A dump cut from the end beside its anchors and no `--as-of`, which read PASS, now reads this way.
- **`--as-of` on an `/audit-export`.** The time you read the export takes precedence over the read time it states about itself (`checkpointEvidence.anchorsJudgedThroughIat`), which is unsigned. A stated read time earlier than the signed `iat` of an entry or checkpoint the export or a walk page holds fails `EXPORT_READ_TIME_INVALID`; an `--as-of` earlier than one is exit `2`, naming the entry.
- **`--acknowledgements <file|dir>`** (repeatable) gives acknowledgements of lost history an `/audit-export` or an export walk does not carry: record exports, the pages of a bulk walk under a platform key, or `acknowledgedRewinds` items, each verified from its own envelope. The report lists them under `acknowledgements` and the walk's lost-history line names where each came from, including those a bulk page from Server 4.0.0 carries (`exportMetadata.acknowledgedRewinds`), read with no flag, so an org admin's walk accounts for an acknowledged rewind. A page's item whose unsigned `coveredRanges` are not its signed `coveredFindings` for the chains on that page fails `REWIND_ACKNOWLEDGEMENT_INVALID`, as on an `/audit-export`. A `GET /v1/admin/vault/rewind` response is exit `2`, naming the file; a dump holds its own and refuses the flag.
- **`--list-anchors`.** The anchor documents of chains the artifact does not hold are counted on one line; the flag lists each.
- **Schema-chain row payloads.** A payload key the row's statement does not sign and the Server does not write unsigned fails `CHAIN_PAYLOAD_BINDING_MISMATCH`; the ones the Server writes unsigned are listed in a note as `payload.<key>`.
- **The org-read log from the API.** `agledger-verify` takes a signed tree head of `GET /v1/audit/org-reads/checkpoints` (or the co-sign response) and verifies its claim, signature and key window under `--keys`, walked from `--trust-anchor`. `--proof <file>` verifies an inclusion proof against it, walked from the leaf `--leaf <file>` names: a row of `GET /v1/audit/org-reads` (its leaf hash placed in the tree, its other columns bound to nothing signed), a page holding it, or a dump's `org_admin_reads` row (leaf hash recomputed from its envelope, columns held to its signed claim, its `read_at` no more than 300 seconds before the signed `iat`, as on a whole dump, which holds its rows and tree heads to the same rule). A row whose bytes do not hash to its leaf hash says so, and its signature reads not checked. Pages of both listings, given together, are walked and every tree head the leaves reach is recomputed from them. `--cosign-key <witnessKeyId>=<key>` verifies a witness co-signature, and `--require-cosignature` fails a tree head without one. The exit codes are the ones every other input takes.
- **`--anchor-doc <file|dir>` and `--as-of <instant>`: the anchor bucket.** Each anchor document, a file or a directory walked for `.json` files, is compared with the chain its checkpoint signs when that checkpoint verifies under the artifact's keys with its signed `iat` inside the key's window. An unaccounted cut, rewrite or fork fails `ANCHOR_CHAIN_CUT`, `ANCHOR_CHAIN_REWRITTEN` or `ANCHOR_FORK` (exit 1); every other document is listed as not comparable with its reason; one whose signature this host refuses to compute reads exit 4 when nothing else fails. On a dump the RESTORE_EPOCH acknowledgements of its platform-ops chain account for the lost history they cover, and the report says when an org-scoped dump leaves that chain out. The bucket key is read from each path. An unreadable path, a file that is not JSON, or a directory that holds no `.json` file is exit 2. The library takes `anchorDocuments` and `asOf` on `verifyDump` and `verifyDumpStreaming`, and the report carries `vault.anchors`. An `--as-of` earlier than the signed `iat` of an entry or checkpoint the dump holds is exit `2` naming it, as on an export or a walk (the library throws `TypeError`).
- **Anchor documents and signed checkpoints on export walks.** `--anchor-doc` now applies to a walk of the bulk or schema-chain export, judged through `--as-of`, else the latest page's read time (a schema-chain walk through the checkpoint block it applies). Two bucket copies holding one object key are read with one `--anchor-doc` per bucket directory, and their disagreement is `ANCHOR_FORK`. A chain the walk holds in part is judged only at the positions it holds (`chain_held_in_part`), and a bulk walk under a platform key that holds the platform-ops chain whole reads its RESTORE_EPOCH acknowledgements. New `--checkpoints <file>` (repeatable) takes pages of `GET /v1/audit-vault/checkpoints`: each checkpoint filed under a chain the walk holds is verified and held to the entry at its position, a disagreement fails `CHECKPOINT_HASH_MISMATCH` or `CHECKPOINT_ROW_MISSING`, and the report's `chain ends` line says how many chains a signed checkpoint holds at their last position and how many listed checkpoints this host could not check (JSON `outcome` `unchecked`). A walk of one page reads its `to` bound from the page's `queryHash`, and the text report names the query the pages establish.
- **`--compliance-record <file>`** holds the body of each compliance record given (the response of `GET /v1/records/{id}/compliance-records/{complianceRecordId}`) to the `COMPLIANCE_ATTESTATION` entry that names it, through verify-core: `CONTENT_HASH_MISMATCH`, `CONTENT_FIELD_DRIFT` and `CONTENT_ROW_UNSIGNED`. The export's `integrity.contentBinding` is printed beside each entry as the Server's unsigned answer.
- **An export's entry count line** names a signed checkpoint as what holds the count, and calls the export's own `expectedEntries` or stated count unsigned where nothing signed holds it.
- **An export's acknowledgements of lost history and coverage fields** are verified and printed (verify-core's `REWIND_ACKNOWLEDGEMENT_INVALID` and `CHECKPOINT_COVERAGE_MISMATCH`), and its embedded checkpoint is placed in its key's window by the `iat` it signs.
- **Dumps and exports from a Server that signs entries in batches.** A dump's `vault_batch_heads.ndjson` and `vault_batch_leaves.ndjson` are read when present, and an entry that carries the batch marker is verified through its leaf and the signed head (verify-core's `BATCH_UNATTESTED`, `BATCH_LEAF_MISMATCH` and `BATCH_HEAD_INVALID`). The report gains `vault.batchedEntries`, `vault.pendingEntries` and `vault.batchHeadCount`, and the text report a `batched` line. An `/audit-export` file reports `batched` and `pending` on its signature coverage line. New exports: `DumpBatches`, `batchChainKey`, `BATCH_FILENAMES`, `streamBatchLeaves`, and the `BatchHeadDump` and `BatchLeafDump` row types. `Dump` gains optional `batchHeads` and `batchLeaves`, and `verifyVaultChains` an optional fifth argument.
- **`--federation-key` takes an ML-DSA-87 or ES384 key**, and a sealed peer message or key-history statement signed by one verifies in the base64url form a Server from 4.0.0 writes. Ed25519 keys verify as before, for messages an earlier Server sealed.
- **ML-DSA and ES384 vault keys** verify, through verify-core.
- **The history seal.** A dump's `vault_history_seals.ndjson` and `vault_history_seal_leaves.ndjson` are read when present. With a `--trust-anchor` that reaches an ML-DSA key, every entry and vault checkpoint an Ed25519, ES256 or ES384 key signed is held to the seal an ML-DSA key signed at that key's retirement: at or below its chain's sealed tip, with the sealed tip the entry the dump holds (verify-core's `HISTORY_SEAL_INVALID`, `HISTORY_SEAL_EXCEEDED` and `HISTORY_SEAL_MISSING_CHAIN`). A classical key no seal covers leaves its entries valid and unsealed, and the dump reads `unanchored`, never `trusted`. The report gains `vault.sealedEntries`, `vault.unsealedEntries`, `vault.unsealedKeys` and `vault.historySealCount`, and the text report a `history seal` line for dumps and exports. New exports: `DumpHistorySeals`, `HISTORY_SEAL_FILENAMES`, `streamHistorySealLeaves`, and the `HistorySealDump` and `HistorySealLeafDump` row types. `Dump` gains optional `historySeals` and `historySealLeaves`, `DumpKeyTrust` an optional `trust`, and `verifyVaultChains` an optional sixth argument.
- **`--agent-keys` takes ML-DSA-87, ML-DSA-65 and P-384 cert keys** (`{"kty":"AKP","alg","pub"}` and `{"kty":"EC","crv":"P-384","x","y"}`), and a dump's own `EPHEMERAL_CERT_ISSUED` entries supply keys of those forms too. An agent signature is verified under its cert key's own algorithm. Ed25519 cert keys verify as before.
- The conformance corpus is regenerated from Server 4.0.0 and gains five kinds, each with its own manifest: `federation`, the export walks `bulk` and `schema-chain`, `anchor` (a record export beside its anchor documents) and `attestation` (a record export beside its compliance records), with the corpus's `SPEC.md` now pinned in `CORPUS-LOCK.json`. The walk, anchor and attestation vectors run through the CLI's own entry point with the flags their manifest names and no `--as-of`, and a manifest or a vector kind no runner reads fails the suite. The runners follow that spec: a vector is skipped only when this host cannot compute an algorithm it names; a failing vector's first failure carries its code; a pass reads the verdict the vector names, or `trusted` when it pins `trustAnchors` (which export vectors are now given); and every dump vector, the batched and history-seal ones included, runs through the streaming verifier the CLI uses.
- **An `/audit-export` is held to the checkpoint it embeds, and its Receipts are verified** (verify-core's `checkpoint_evidence` and `receipts` checks). The checkpoint is signed, so an export cut below it fails `CHECKPOINT_ROW_MISSING` even with its stated counts deleted. A Receipt that does not prove its entry fails `RECEIPT_INVALID`.
- **The issuer a dump's entries are signed under is tracked through the platform-ops chain.** An issuer that neither began the chain nor is reached by an `ISSUER_CHANGE_ANNOUNCED` and `ISSUER_CHANGED` pair, or an entry under a successor written before its announcement, fails `CHAIN_ISSUER_CHANGE_UNEXPLAINED`. A dump scoped to one org carries no platform-ops chain and is not checked.
- **`org_admin_reads` rows carry `actor_oidc_iss` and `actor_oidc_sub`** when the Server records them, typed on `OrgAdminReadDump`. A row whose pair differs from the person its leaf signs as `predicate.on_behalf_of.oidc` fails `TENANT_READ_OIDC_MISMATCH`.
- `agledger-verify <file>` reads the HTML audit export (`?format=html`): it verifies the JSON export the page embeds, so a saved page verifies without extracting anything by hand. A page with no embedded export, or with more than one, cannot be verified (exit 2).
- Compliance records of another record given with `--compliance-record` are named in the text report as well as under `otherRecords` in JSON.

### Changed

- **Node.js 24.6.0 is the floor** (`engines.node` is `>=24.6.0`, was `>=24.0.0`): the Server's default signing algorithm is ML-DSA, which Node.js computes from 24.6.0. On an older Node.js `agledger-verify` reaches no verdict. It names the running version, says 24.6.0 or later is needed and that nothing was checked, and exits `2`; under `--report-format json` the `error.kind` is `runtime`, with `nodeVersion` and `floor`. `--help` and `--version` still answer there.
- **A run that would be valid had the checks this host refused verified reads `[COULD NOT VERIFY]`, exit `4`, where it read failed.** On a host whose OpenSSL FIPS provider is active, an Ed25519 export or dump used to read `[FAIL]`, exit `1`, over findings that each said they were not tamper evidence. When this host refused signature checks under an algorithm this verifier supports, the verifier runs the same input again as though exactly those checks had verified; if that run passes, the headline now says how many signature checks could not be computed and under which algorithms, that nothing was found wrong and the signatures this host refused were not verified, and what to do. Every failure is still listed, and findings that follow from the refused checks (a closure or an entry the walk could not reach past an Ed25519 pin) are marked as such. The JSON `verdict` is `unverifiable`, `ok` stays `false`, and the report gains `uncomputable` (the count, key statements included, the algorithms with their cause, the consequences, and what the second run assumed). Under a `--trust-anchor` this host computes, a key is trusted only through signatures this host computed: the second run assumes only refused signatures over data, a succession with one refused half carries only the edge whose own half this host computed (so the Ed25519 history of a Server that moved to ES384 reads `[COULD NOT VERIFY]` under the ES384 pin), and entries re-signed under another key with a forged succession whose Ed25519 half this host cannot check read `[FAIL]`. With no such pin, the key statements this host could not check are assumed too, and the text then says only that no signature was verified under an established key, names the pin given (or that none was), and names the two ways out: pin the Server's current key of an algorithm this host computes, or verify on a host that computes the algorithm. `uncomputable.assumed` (`data` or `data-and-key-statements`) and `uncomputable.anchorAlgorithms` say which applied. A pin that names no key in the input reads as no pin does there (exit `4`, `uncomputable.pinUnmet: true`), where a host that computes everything reads exit `3`. A signature of the wrong length is `CHAIN_SIGNATURE_INVALID` and an all-zero one the unsigned sentinel on every host, and a row's key window is checked before whether this host could compute its signature or establish its key, at every signed site of a dump (entries, checkpoints, read-log leaves, tree heads): a row written after its key retired names that failure whatever this host computes. Anything else failing is still `[FAIL]`, exit `1`, and so is a check under a key of a type this verifier cannot compute: the verdict is reserved for a refusal the verifier establishes on this host by its own known-answer test, which nothing in the input can change, so on a host that computes every algorithm this verifier supports no input reads `[COULD NOT VERIFY]`. A failed run names as "broken at" the first failure that is not a check this host could not compute, and sums those up on their own line; where the run reaches none (a read log stops at its first leaf this host could not check), it names the second run's first break, which the refused checks do not explain; a dump report gains `brokenAt`, and its `vault` and `orgAdminReads` gain `firstFailure` and `firstRefutation`, held past the cap on listed failures. Exit `2` keeps its meaning: no verdict, the input could not be read. A dump report's `vault` and `orgAdminReads` gain `failureCodes` (every distinct code found, past the cap) and `uncomputableCount`, `vault` gains `uncomputableAlgorithms` (those of its agent and federation keys), and `Verdict` gains `unverifiable`.
- **A pin held since before the Server moved to ML-DSA reads not anchored, exit `3`, where it read failed.** A `--trust-anchor` on an Ed25519, ES256 or ES384 key does not reach the ML-DSA key it handed over to, so the entries, closure and seal under the ML-DSA key fail from that pin alone. When everything verifies with the handed-over key pinned as well, the report now says that in its headline (verify-core's `pinPredatesDetail`), names the key under `handed to`, lists the findings as following from the old pin, and exits `3` with `verdict` `unanchored` and `keyTrust.successorPins` in JSON. Dumps and `/audit-export` files alike; `assembleReport` takes an optional rerun for it, and `pinPredatesDetail` is re-exported from verify-core. Anything else wrong beside the old pin still fails, exit `1`. A note that names a key to pin now adds that the key comes from the artifact and is confirmed with the operator first.
- **A file that is neither a dump directory nor an `/audit-export` document** gets a one-line pointer to `--help` in place of the whole help text, and its message also arrives as JSON under `--report-format json`; the exit code is unchanged. `auditVaultExportKind` and `NOT_A_RECORD_EXPORT` are re-exported from verify-core.
- **The `agentKeys` option of `verifyDump` and `verifyDumpStreaming` takes an entry wrapped as `{ publicKeyJwk: {...} }`** as well as a bare JWK, as `--agent-keys` always has. The `AgentKeyEntry` type is re-exported from verify-core.
- **A key-history statement that does not verify takes no part.** `--federation-key-history` used to refuse a history holding any statement that does not verify. It now leaves that statement out, with the keys it alone links, and refuses the history only when it admits none of the keys given by `--federation-key` for that hub.
- `LICENSE` section 7 names AGLedger as the only trademark of AGLedger LLC.
- The README's `agentKeys` example is a P-384 cert key and its `--federation-key` examples are ES384 keys, the forms a Server from 4.0.0 issues.

### Fixed

- **`agledger-verify <target> | head` exits quietly** with the run's exit code when the reader closes the pipe, where it printed a Node stack trace for the unhandled `EPIPE`.
- **`agledger-verify` writes the whole report to a pipe.** A report larger than the pipe's buffer (a JSON report on a dump with many failures or accounted entries) was cut off when read through a pipe, as with `agledger-verify ./dump -f json | jq`, because the process exited before stdout drained. It now exits once the report is written, with the same exit code.

## [2.2.0] - 2026-11-23

Requires `@agledger/verify-core` 2.2.0.

### Added

- **`--allow-after-retirement`.** A sealed federation message signed by a peer key more than 300 seconds after that key's retirement fails `CHAIN_FEDERATION_WIRE_INVALID`, as the verifier now holds it. The flag accepts such a message and counts it as `after-retirement` in the peer-message line, for a peer that kept signing briefly after rotating because its process had not restarted. It applies to a dump directory and to an `/audit-export` file, and `allowAfterRetirement` is the matching `verifyDump` and `verifyDumpStreaming` option.
- **`--expected-entry-count <n>`.** Holds an `/audit-export` to an entry count taken out of band (verify-core's `expectedEntryCount`). The counts an export states about itself are unsigned, so an export cut from the end with them deleted used to exit `0`; with the flag it fails `CHAIN_POSITION_GAP`. The `entry count` line of the text report names the count the chain was held to, and suggests the flag when there was none. A dump directory refuses it.
- **Checkpoints and the read log are held to their signing key's window.** A vault checkpoint, read-log leaf or read-log tree head written outside the signed window of the key that signed it now fails, where a dump holding one used to verify clean. The check runs after the signature verifies and uses the time the item was written. New codes: `CHECKPOINT_KEY_NOT_YET_ACTIVE` and `CHECKPOINT_KEY_EXPIRED` (vault checkpoint), `TENANT_READ_KEY_NOT_YET_ACTIVE` and `TENANT_READ_KEY_EXPIRED` (leaf), `TENANT_CHECKPOINT_KEY_NOT_YET_ACTIVE` and `TENANT_CHECKPOINT_KEY_EXPIRED` (tree head). An item written exactly at the retirement passes. With `--trust-anchor` the window is the one the key's signed statements give; without it, the one the dump's key list gives.
- **Checkpoints, leaves and tree heads covered by a `--distrusted-key` entry are set aside.** After a leaked-key response, everything the old key signed before a trusted key retired it is now listed and never counted as evidence, as chain entries already were. Before this, those items failed as unanchored, and one planted under the leaked key raised `CHECKPOINT_ROW_MISSING`, a root mismatch or a fork on an intact chain or log. They appear as `vault.accountedCheckpoints` with `vault.accountedCheckpointCount`, and `orgAdminReads.accounted` with `orgAdminReads.accountedCount` (`AccountedReadLogEntry`). A leaf set aside keeps its index, hash and claim checks. A chain whose only checkpoints are set aside is `CHECKPOINT_ACCOUNTED_ONLY`, and more than `ACCOUNTED_CHECKPOINT_RUN_CAP` (1000) set aside above the newest one that is not is `CHECKPOINT_ACCOUNTED_RUN_EXCEEDED`.
- **A record export with its tail cut off fails.** An export with fewer entries than `exportMetadata.expectedEntries` is `CHECKPOINT_ROW_MISSING`, and fewer than `exportMetadata.totalEntries` is `CHAIN_POSITION_GAP`. Both exit `1`. The text report has an `entry count` line saying which count the chain was held to, and the JSON carries `entryCount` (`expectedEntries`, `statedEntries`). An export that verified on 2.1.0 with its tail removed now fails.
- **Dump reports count the chains a checkpoint holds the length of.** `vault.checkpointedChainCount` is how many of the `recordCount` chains were compared with at least one checkpoint (printed as `checkpointed` in the text report). A chain cut below a checkpoint fails `CHECKPOINT_ROW_MISSING`; the length of a chain with no checkpoint yet is the dump's own, and the report now says how many chains that is.

### Changed

- A sealed federation message is placed in its key's window with 300 seconds allowed at each edge.
- `cborg` is pinned at 7.0.0.

### Fixed

- **A run given a `--trust-anchor` that did not anchor no longer exits `0`.** A forged export or dump that carries its own keys verifies against them and ends `unanchored`. With a pin supplied, that now exits `3` (a new, documented code meaning nothing failed but the pin was not met), so a gate that checks the exit status cannot read it as a pass. A run with no `--trust-anchor` that ends `unanchored` still exits `0`.
- **An untampered export or dump checked against another Server's pin exits `3`, not `1`.** Every signed entry failed `CHAIN_SIGNING_KEY_UNANCHORED`, so the run exited with the tamper code. When the pin reaches none of the artifact's keys and the same run without the pin passes, the verdict is now `unanchored` and the exit code `3`, and the text report opens `[NOT ANCHORED]`. An artifact in which the pin anchors any key still exits `1` on an entry under a key it does not reach, and so does one that fails without the pin.
- **A dump whose `chain_key` differs from its `record_id` is walked chain by chain.** Chains were opened by `chain_key` but closed by `record_id`, so every chain stayed open until the end and a chain that reappeared after another was not refused. Each chain now closes when the next row belongs to a different `chain_key`, which restores the one-chain-at-a-time memory bound and the contiguity refusal.
- **The text report on an `?evidence=true` export no longer calls the inlined evidence a display projection.** Evidence bodies are checked against the hash their entry signs; the note now leaves `evidence` out of the projections and points at the `evidence bodies` line.

## [2.1.0] - 2026-11-05

### Added

- **`--federation-key-history <file>`**: a peer's `GET /.well-known/agledger-federation-keys.json`, given beside the `--federation-key` you hold for its hub. Entries sealed before the peer changed its federation key verify under the key the history links to yours. Each message is placed by its signed `wire.timestamp`, not the entry's unsigned `createdAt`. The peer-message line reports `after-retirement=N` for messages signed under a key the peer had already retired. A hub may be named twice with `--federation-key`, to pin a key no succession links or one the history does not list. Built on `@agledger/verify-core` 2.1.0.
- **Inlined evidence is checked.** On an `/audit-export` taken with `?evidence=true`, each completion's evidence body and each dispute's filed payload is hashed (SHA-256 over RFC 8785) and compared with the `evidenceHash` or `payloadHash` its entry signs. An edited body fails `CHAIN_EVIDENCE_BINDING_MISMATCH` (exit 1) where it used to pass. The export report gains an `evidence bodies` line, which also says when an export carries no bodies, and the JSON report gains `evidenceBinding: { present, verified, clientHashed, failed }`. An encrypted-mode completion counts as client-hashed.
- **`--version` (`-V`)** prints `agledger-verify <version> (@agledger/verify-core <version>)` and exits 0, so an audit record can name the verifier that produced it. It was an unknown flag (usage text, exit 2).
- **`--federation-key <hubId>=<key>`, and `federationKeys` on `verifyDump` and `verifyDumpStreaming`.** A receiving Server seals each peer message as the peer signed it. Every sealed message is held to its body hash and its entry on every run; one from a hub whose federation key you give is also re-verified under that key, which proves what the peer asserted from this Server's dump or export alone. A bad value is a could-not-verify before anything is read, and a sealed message that does not hold fails `CHAIN_FEDERATION_WIRE_INVALID`. Reports carry `federationWire: { present, verified, failed }` under `vault` and on an export result, and the text report has a `peer msgs` / `peer messages` line that distinguishes a key that did not match from a hub given no key.

### Fixed

- On a failed run, the `agent sigs` / `agent signatures` line said its counts stopped at the first break in each chain. The walk reads every entry past a break; the counts cover the entries that passed every other check, and the line now says that.

## [2.0.0] - 2026-10-05

This release targets AGLedger API 2.0 and reads nothing older. It is built on `@agledger/verify-core` 2.0.0.

### Breaking

- **A run without `--trust-anchor` passes flagged, never as trusted.** Reports carry a `verdict`: `trusted` (clean, every signing key anchored to a pin), `unanchored` (clean, no pin given) or `failed`. An unanchored pass keeps `ok: true` and exit `0`, and says so everywhere: the text headline is `[VERIFIED, NOT ANCHORED]` with lines explaining that it is not a trusted verdict and how to get a pin from the operator (a trusted pass is `[PASS]`, a failure `[FAIL]`). The JSON carries `verdict: "unanchored"` and `keyTrust.status: "no_anchor"`. A gate that needs a trusted verdict reads `verdict` or passes `--trust-anchor`.
- **The org_admin_reads tree is RFC 9162.** Each leaf hash is recomputed as hex(sha256(0x00 || cose_sign1)) and each tree head's root as the RFC 9162 root, the construction API 2.0 writes. A dump from an older Server fails `TENANT_READ_LEAF_HASH_MISMATCH` on every leaf. The re-exports `merkleRoot` and `verifyInclusion` are removed; `orgReadLeafHash`, `orgReadMerkleRoot` and `verifyOrgReadInclusion` replace them.
- **A dump directory must contain `vault_key_statements.ndjson`**, which every API 2.0 dump writes. Without it the CLI exits `2`. `Dump` and `DumpFiles` gain `keyStatements`.
- **`--require-out-of-band-keys` is now `--require-supplied-keys`.** A key fetched from the Server comes from the same store an attacker would alter, so "out of band" promised independence it never gave. The old flag is refused with a message naming the new one. The export report's `key provenance` reads `supplied=` where it read `out-of-band=`, and the `OutOfBandKeyEntry` re-export is `SuppliedKeyEntry`.
- **`verifyVaultChains` and `verifyOrgAdminReadsChains` take the result of `walkDumpKeys`** in place of the raw signing-key rows, and `assembleReport` takes it as a third argument, so both passes grade against one verdict on each key. `VerifyReport` gains `verdict` and `keyTrust`; `ok` is false only for the `failed` verdict. `vault.optionalChecks` gains `key_anchoring`.
- `FailureCode` is now verify-core's `FailureCode`, which carries the read-log and key codes this package used to add itself.

### Added

- **Key anchoring on the dump path.** `--trust-anchor sha256:<hex>` (repeatable) and `trustAnchors` in `VerifyDumpOptions` pin vault keys held out of band. The dump's key statements are walked in write order and every row a vault key signs is graded against the result, using the Server's codes: `CHAIN_SIGNING_KEY_UNANCHORED` (chain entry), `CHECKPOINT_KEY_UNANCHORED` (vault checkpoint), `TENANT_READ_KEY_UNANCHORED` (read-log leaf), `TENANT_CHECKPOINT_KEY_UNANCHORED` (tree head). An anchored key is held to the window its statements sign. A key reached only through a statement this host cannot compute is `undecided`, and what it signed is `CHAIN_UNSUPPORTED_ALGORITHM`. Findings about the statements (`KEY_STATEMENT_INVALID`, `KEY_CLOSURE_INVALID`, `CHAIN_KEY_WINDOW_DRIFT`) fail the dump and are listed under `key anchoring` in text and in `keyTrust.findings` in JSON.
- **`--distrusted-key` and `distrustedKeys`**, matching the operator's `VAULT_DISTRUSTED_KEYS` (`sha256:<hex>`, optionally `@<RFC 3339 instant>`), given once per key. What such a key stored from that instant on, or with no instant from the retirement a trusted key signed for it, counts for nothing. Given without a pin it is refused (exit `2`, or `TypeError` from the library), as is a pinned key distrusted with no instant. A pin beside a dated entry for the same key (`sha256:<hex>@<instant>`) is accepted: the pin vouches for what the key stored before the instant. `verifyDump` and `verifyDumpStreaming` throw `TypeError` on an option they do not read, so a misspelt one cannot switch a check off, and `verifyDumpStreaming` refuses a malformed anchor or distrusted key before it reads the directory. `--distrusted-keys` is refused with a message naming `--distrusted-key`.
- **What a distrusted key signed before a trusted key retired it is accounted for on a dump, not failed.** A chain entry the key signed outside its trust is listed with the code `CHAIN_SIGNED_BY_DISTRUSTED_KEY` in `vault.accounted` (capped at `MAX_REPORTED_FAILURES`) with the total in `vault.accountedCount`; a key statement it signed is listed in `keyTrust.accounted`. The text report lists both as `accounted for`. They are not verified, do not count toward `vault.signedEntries`, and fail nothing, so a dump whose only such items are accounted for passes. The JSON keys match the Python `agledger-verify`. `AccountedEntry`, `AccountedEntryCode`, `ACCOUNTED_ENTRY_CODE`, `DistrustSpan` and `KeyTrustNote` are re-exported from verify-core. On an export file such entries and statements still fail.
- **An export's `distrustedFrom` is read.** Where the Server's `VAULT_DISTRUSTED_KEYS` entry cut a key's retirement and the run was not given the same `--distrusted-key`, the `CHAIN_KEY_WINDOW_DRIFT` (or `KEY_CLOSURE_INVALID`) finding names the entry to confirm with the Server's operator instead of reading as a rewritten value. It also says when the entry you gave carries another instant, and an earlier given instant is a note. Verdict and exit code are unchanged.
- **The CLI's findings, notes and failures name its flags.** Where verify-core's wording names an option, the text and JSON reports say `--distrusted-key`, `--trust-anchor`, `--require-key-id` and `--require-supplied-keys`. The library's results keep verify-core's option names.
- Both flags apply to an `/audit-export` file too, and the export JSON carries `verdict` beside verify-core's result.
- **The signed claims are checked against their rows.** A vault checkpoint whose envelope does not decode as a claim, or whose signed position, tip hash, record subject or key id differs from its row, fails `CHECKPOINT_CLAIM_MISMATCH`. A read-log leaf whose signed position, previous-leaf hash, record id or record subject differs from its row fails `TENANT_READ_CLAIM_MISMATCH`. A read-log tree head whose signed size, root, count or key id differs fails `TENANT_CHECKPOINT_CLAIM_MISMATCH`. Before this, a rewritten value beside an intact envelope passed. `cborg` is now a runtime dependency, to read the claim as the Server does.
- **With a pin, the instant the install began signing is held to the signed activations too.** The unsigned-row rule dates the install's first signature from the earliest activation time the dump's signing keys list, which is unsigned. With `--trust-anchor`, the activations the anchored keys' statements sign count as well and the earliest stands, so removing the dump's unsigned activation time or moving it later no longer switches the rule off.
- **A pin over a dump with nothing signed by a key it anchors is not a trusted pass.** When `--trust-anchor` was walked but no vault entry verified under an anchored key (for example a dump of history written before the install began signing), `keyTrust.status` is `no_anchored_signature` and the verdict `unanchored`: exit `3`, headline `[VERIFIED, NOT ANCHORED]`. `vault.signedEntries` counts the entries whose signature verified, and `vault.optionalChecks.key_anchoring` is `not_checked` when a pin was given but no entry reached the anchoring check.
- **A vault row with no readable time fails closed.** An entry with a null, missing or unparseable write time fails `CHAIN_MALFORMED_ENTRY` wherever its key's window or the start of signing needs one. Before, nulling every write time let entries signed by a distrusted key after its cutoff pass. An unsigned vault checkpoint, read-log leaf or tree head with no readable time once signing began fails its unsigned code.
- **Malformed rows are failure codes, not exceptions.** A null or dropped `payload` fails `CHAIN_PAYLOAD_BINDING_MISMATCH`; a key row with no `public_key` is no key, so what names it fails `CHAIN_SIGNATURE_MISSING_KEY`; a retyped `chain_key`, a null checkpoint or read-log `record_id` and a null tree-head `root_hash` no longer throw; a `tree_size` that is not a safe integer fails `TENANT_CHECKPOINT_LEAF_COUNT_MISMATCH`; rows whose `chain_position` or `leaf_index` is not a safe integer sort last and fail their position or index check.
- A vault checkpoint, read-log leaf or tree head whose `cose_sign1` is null now fails `CHECKPOINT_CLAIM_MISMATCH`, `TENANT_READ_LEAF_HASH_MISMATCH` or `TENANT_CHECKPOINT_CLAIM_MISMATCH`. It used to throw, which the CLI reported as exit `2` (could not verify) rather than as a failed verdict.
- A malformed pin or distrusted key, a distrusted key named twice, and a target that does not exist are exit `2`: no verdict was reached. A key statement row with no readable write time is `KEY_STATEMENT_INVALID` (exit `1`). The flags, these refusals, their messages and the headlines are the same in the Python `agledger-verify` and in `agledger verify`.
- New exports: `walkDumpKeys` and `MAX_REPORTED_FAILURES` (the cap on each report section's failure list); the types `DumpKeyTrust`, `KeyTrustOptions`, `VaultChainOptions`, `KeyStatementDump` and `Verdict`; and re-exports of `computeKeyTrust`, `applyKeyTrust`, `parseTrustAnchors`, `parseDistrustedKeys`, `spkiSha256` and the `KeyTrust`, `KeyTrustReport`, `KeyTrustStatus` and `DistrustedKey` types. `KeyTrustStatus` is `walked`, `no_anchor` or `no_anchored_signature`; only `walked` on a clean run gives the `trusted` verdict.
- **A full dump re-verifies sealed agent signatures without `--agent-keys`.** The dump verifier takes the cert public keys the platform-ops chain signs, from a chain it has verified clean and only from entries whose vault signature checked. They are used beside any `--agent-keys` / `agentKeys`, and the dump report counts them as `vault.certKeysFromChain`. The `agent sigs` line says when the keys came from the dump.

### Fixed

- **An unsigned row written once the install signs is a break.** The instant the install began signing is the earliest activation time among the dump's signing keys, retired keys included. An unsigned chain entry written at or after it, or after a signed entry in the same chain, fails `CHAIN_ENTRY_UNSIGNED`. An unsigned vault checkpoint written at or after it fails `CHECKPOINT_UNSIGNED`. On the cross-party read log, a leaf with the unsigned sentinel key id `0000000000000000` fails `TENANT_READ_LEAF_UNSIGNED` when read at or after that instant or after a signed leaf in the same org's log, and an unsigned tree head written at or after it fails `TENANT_CHECKPOINT_UNSIGNED`. An existing tamper finding keeps its own code. Unsigned rows from before the first key activation stay reduced coverage, so an install that never registered a key still verifies. Before this, an unsigned entry or checkpoint anywhere was only reduced coverage.
- **A read-log leaf's signature is verified.** A leaf that names a real key now has its COSE_Sign1 signature checked under that key: one that does not verify, carries an all-zero signature, or does not decode fails `TENANT_READ_SIGNATURE_INVALID`, and a key id the key registry does not hold fails `CHAIN_SIGNATURE_MISSING_KEY`. Only the leaf hash and index were checked before, so a restamped leaf passed.
- **A chain-entry failure names the chain it is on.** A failure on a schema chain now reads `Chain schema:<orgId> pos N` instead of presenting the chain key as a record id, and a failure on a per-record chain reads `Record <id> pos N`.
- **An all-zero signature on a chain entry that names a signing key fails `CHAIN_SIGNATURE_INVALID`** rather than being graded unsigned.
- **The README wrongly said neither a dump nor an export carries cert public keys.** A dump not scoped to one org does: each `EPHEMERAL_CERT_ISSUED` entry on the platform-ops chain signs its cert's `publicKeyJwk` (API 1.8.0 on). An org-scoped dump leaves that chain out, a per-record `/audit-export` does not include it, and a cert issued before 1.8.0 carries only its thumbprint. The README and `--help` now say so.

### Changed

- The export path walks key statements in write order too, so an export and a dump of the same Server are walked alike. The write times decide only the order; they are not signed, so a key statement signed by a key in `distrustedKeys` counts for nothing whatever time it carries. A statement that counts for nothing only because its signer is distrusted, dated before the cutoff by the export's own unsigned write time, is a `keyTrust.notes` entry rather than a finding, so an honest rotation away from a key distrusted afterward still passes pinned on its successor. The text report lists each note under `key anchoring`.
- Requires `@agledger/verify-core` 2.0.0.
- The conformance corpus is regenerated from API 2.0.0 and adds the key-statement, unsigned-row and RFC 9162 vectors. Pinned on the Server's current key, the three registry column-edit vectors (`chain-key-expired`, `chain-key-not-yet-active`, `valid-rotation-boundary`) read as `KEY_CLOSURE_INVALID` or `CHAIN_KEY_WINDOW_DRIFT` rather than the window codes their manifest names, since a pinned walk holds entries to the signed window; unpinned they give their manifest verdicts.
- The agent-signature line reads `no key for their cert` where it read `no key supplied for their cert`, since a key can now come from the dump.
- On a failed run the agent-signature line says its counts stop at the first break in each chain; it used to say `none on the chain` when signatures sat beyond the break.
- An `/audit-export` file verify-core refuses as malformed is reported with the file's name, and the note on the `--keys` file's shape is added only when `--keys` was given and is what was refused.
- A vault row with no `cose_sign1` is described as carrying no signed envelope (a Server that predates it, or a removed column) rather than as a "pre-2.0 dump shape".

## [1.6.0] - 2026-09-21

### Added

- **`--agent-keys <file>`** re-verifies, offline, the agent signatures sealed in chain entries, on a dump directory and on an `/audit-export` file. The file holds the Ed25519 public keys of agent ephemeral certs as one JWK, a list of JWKs, or a `{keys: [...]}` JWK Set (an entry may wrap its key as `{publicKeyJwk: {...}}`), the same shapes `agledger verify --agent-keys` takes. An entry whose sealed cert thumbprint names one of the keys has its agent signature checked, and one that does not verify fails `CHAIN_AGENT_SIGNATURE_INVALID`. A file with no keys, or with anything that is not an Ed25519 JWK, exits 2 with a message saying what is wrong.
- Both reports say whether the check ran and count agent signatures present and verified: an `agent sigs` / `agent signatures` line in text, and `optionalChecks.agent_signature` plus `agentSignatures` in JSON (on the dump report, under `vault`). Without `--agent-keys` the check is reported as not run and no verdict changes.
- The dump report's `vault` gains `optionalChecks`, saying which input-gated checks (payload binding, OIDC actor, key validity window, agent signature) ran on at least one chain.
- `verifyDumpStreaming`, `verifyDump` and `verifyVaultChains` take an options argument with `agentKeys`. `buildAgentKeyRegistry` and the `AgentPublicKeyJwk`, `AgentKeyRegistry`, `OptionalCheck`, `CheckApplicability` and `VerifyDumpOptions` types are exported.

### Fixed

- **Actor attribution is verified, not displayed on trust.** An export's `actorId`, `actorOwnerId` and `actorRole` are signature-covered, but nothing compared them with the signed values, so an export or dump row could be re-attributed to another actor and still verify. They are now cross-checked per entry, on a dump directory and on an `/audit-export` file, and a divergence fails the new `CHAIN_ACTOR_ATTRIBUTION_MISMATCH`. The text report's `note` line now states whether attribution was cross-checked and agrees, or that the export carried no signed actor claim to check it against.
- Row copies of `on_behalf_of` or `traceparent` are held to the value the entry signed: a rewritten or added copy now fails `CHAIN_PAYLOAD_BINDING_MISMATCH` instead of verifying, in a dump and in an export.
- Conformance corpus regenerated against API 1.8.0 (export slice 23 to 32 vectors, dump slice 12 to 18), including vectors for actor attribution and agent signatures.

### Changed

- Requires `@agledger/verify-core` 1.5.0.
- `LICENSE` is updated: it states that AGLedger LLC does not receive, inspect or use the data you process through your deployment and collects no product usage information from it, names AGLedger and Settlement Signal as trademarks of AGLedger LLC, and refers to issued or pending U.S. patents.

## [1.5.3] - 2026-09-10

### Changed

- `LICENSE` section 6 names the ciphers this package line ships: Ed25519 (EdDSA), ECDSA P-256 with SHA-256, HMAC-SHA-256, AES-256-GCM, HKDF-SHA-256 and SHA-256. No code changed.

## [1.5.2] - 2026-08-30

Documentation only. Verification behaviour is identical to 1.5.1.

### Added

- The README documents how to install the package.

## [1.5.1] - 2026-08-07

### Fixed

- **A FIPS-locked host no longer reports an intact Ed25519 dump as tamper.** The FIPS provider carries no EdDSA, and the refusal to compute the signature was reported as `CHAIN_SIGNATURE_INVALID` on every entry. It is now `CHAIN_UNSUPPORTED_ALGORITHM`, naming the provider as the cause and pointing at an unrestricted host. Still `[FAIL]` and exit 1, because an unverified chain is not a verified one, but no longer grounds for a tamper investigation.
- Checkpoint failure messages no longer say a signature failed when it was never checked. They now read "signature could NOT BE CHECKED" plus the reason and the remedy.

### Packaging

- Source maps are no longer published; they pointed at sources the package does not ship.

## [1.5.0] - 2026-08-07

### Fixed

- **A healthy schema chain no longer fails the whole dump.** A stock Compose install, untouched, returned `[FAIL]` and exit 1 with `CHECKPOINT_ROW_MISSING`, a tamper alarm for any audit gate wired to the exit code. Checkpoints are now grouped by `chain_key`, falling back to `record_id` so older dumps verify as before.
- Failures name a schema chain as `Chain schema:<orgId>` instead of `RecordRow <uuid>`.

### Changed

- `CHAIN_KEY_NOT_YET_ACTIVE` is reported for an entry written before its signing key's activation; `CHAIN_KEY_EXPIRED` now means the retirement side only. Previously both directions reported "expired". Verdicts are unchanged. (Via `@agledger/verify-core` 1.3.0.)

## [1.4.0] - 2026-08-05

### Added

- **ES256 verification** across every surface this package checks (chain walk, vault checkpoints, org-admin-reads signed tree heads), chosen from the trusted key rather than the envelope header. Algorithms beyond this build (ES384, ES512, ES256K) still fail closed as `CHAIN_UNSUPPORTED_ALGORITHM`. Ed25519 chains verify exactly as in 1.3.1. (Via `@agledger/verify-core` 1.2.0.)

### Changed

- Conformance corpus regenerated against API 1.3.4 with ES256 vectors, including `es256-header-alg-mismatch` (a valid ES256 signature under an EdDSA header reads as `CHAIN_ALG_MISMATCH`).

## [1.3.1] - 2026-08-05

### Fixed

- **An empty-string `signing_key_id` is no longer treated as unsigned.** Only null or missing means unsigned, so a tampered empty value now fails `CHAIN_SIGNATURE_MISSING_KEY` instead of skipping the signature check. Applies to the chain walk and to both checkpoint kinds.

## [1.3.0] - 2026-08-05

Legitimate Ed25519 dumps verify identically; what changes is fail-closed classification of tampered and non-Ed25519 inputs.

### Changed

- Takes `@agledger/verify-core` `^1.1.0`, inheriting key-bound algorithm dispatch, the tamper-class `CHAIN_ALG_MISMATCH`, the fail-closed `CHAIN_UNSUPPORTED_ALGORITHM`, signed-kid binding (`CHAIN_SIGNING_KEY_DRIFT`) and rejection of untagged COSE_Sign1.
- **Checkpoint signature checks fail closed on every non-ok outcome.** Vault checkpoints and org-admin-reads signed tree heads previously passed an all-zero signature on a checkpoint that claims a signing key. Any non-ok outcome now fails with `CHECKPOINT_SIGNATURE_INVALID` / `TENANT_CHECKPOINT_SIGNATURE_INVALID`, or `CHAIN_UNSUPPORTED_ALGORITHM` when the key's algorithm is beyond this build.
- The signing-key registry's declared algorithm is cross-checked against the key material; a registry row that misdescribes its own key fails `CHAIN_ALG_MISMATCH`.
- Conformance corpus refreshed from Server 1.3.4, with new `chain-signing-key-drift` and `chain-alg-registry-lie` dump vectors.

## [1.2.0] - 2026-08-01

A full-installation dump larger than about 512 MB could not be verified: it died in about a second with `Cannot create a string longer than 0x1fffffe8 characters`.

### Fixed

- **Files are read in chunks and verified one chain at a time**, so file size is bounded by disk and peak memory is the largest single chain rather than the whole vault.
- A chain that reappears after its group closed is reported as `UNSUPPORTED_FORMAT` with an instruction to re-export, instead of silently verifying a partial chain as clean.

### Changed

- **Exit codes split.** `1` is verification FAILED, `2` is could NOT verify. Both were `1`, so a missing or oversized dump looked like a broken chain to any gate wired to "nonzero means tampering". `--report-format json` now emits JSON for input errors too. A script asserting `exitCode === 1` on a bad path will now see `2`.
- **Failure lists are capped**, with the true total in a new `failureCount` field on `VaultChainsReport` and `TenantAdminReadsReport`. A systemic fault yields one failure per entry; one 621 MB dump produced 462,002 failures and 51 MB of stdout, and now produces a 114 KB report. A consumer reading `failures.length` as the count under-reports above 1000 failures.
- `verifyDumpStreaming` is the preferred entry point and is what the CLI uses. `loadDump` and `verifyDump` keep their signatures and produce the same report. No dump-format change.

## [1.1.1] - 2026-07-16

Docs and tooling. No verification or wire-format change.

### Fixed

- README and package links point at the public source repo.

## [1.1.0] - 2026-07-06

**Security:** the CLI now verifies against keys you supply out of band, as the README prescribes. Without them, an export re-signed with a substituted key could pass; upgrade and pass your keys.

### Added

- **`--keys <file>`**: supply out-of-band public keys for an `/audit-export` file. Accepts a `{keyId: SPKI-DER-base64}` map, a `[{keyId, publicKey, ...}]` list, or the raw `GET /v1/verification-keys` response (the `.data` is unwrapped automatically, as in `agledger verify --keys`). Merged over any keys embedded in the export.
- **`--require-out-of-band-keys`**: refuse keys embedded in the export; a substituted key now fails closed (`CHAIN_KEY_POLICY_VIOLATION` at the swapped entry).
- **`--require-key-id <id>`**: reject an otherwise-valid export signed by a retired or unexpected key.
- The text report prints an explicit WARNING when a PASS was earned only against keys embedded in the export itself.
- README: "Independent verification of an export" section with the fetch-keys-out-of-band workflow.

### Notes

- The key-policy flags apply to `/audit-export` files only; a dump directory carries its own signed key history and rejects them with a usage error.
- Without `--keys`, embedded keys are still trusted, and all previously passing and failing vectors keep their results.

## [1.0.2] - 2026-06-29

### Changed

- Documentation wording.

## [1.0.1] - 2026-06-22

### Added

- **Unsigned-projection warning on the audit-export verdict.** When an export lists unsigned projection fields (`verificationGuide.unsignedFields`), a green `[PASS]` now prints a non-fatal `note:` naming them and stating that attribution is the signed `actorOwnerId`/`actorId` UUID, not these labels. `--report-format json` carries the `unsignedProjectionFields` array. No change to chain verification or exit codes.

### Changed

- Requires `@agledger/verify-core` `^1.0.1`.

## [1.0.0] - 2026-06-20

### Changed

- **1.0.0 GA**, aligned with AGLedger API v1.0.0. Requires `@agledger/verify-core` `^1.0.0`. No verifier-logic or CLI changes from 0.1.6; dump-verification behavior and exit codes are unchanged.

Releases before 1.0.0 are listed on npm (https://www.npmjs.com/package/@agledger/verify?activeTab=versions).
