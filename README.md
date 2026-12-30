# @agledger/verify

Standalone offline verifier for a **full AGLedger installation dump**: the
per-record `audit_vault` hash chain, the vault checkpoints, the
`org_admin_reads` Merkle log, and the signed key statements that anchor every
vault key, all read from a static NDJSON dump. No Server, no database, no
network. It reads dumps and exports from AGLedger Server 2.0 or later.

Built on
[`@agledger/verify-core`](https://www.npmjs.com/package/@agledger/verify-core):
the per-record (and per-org schema-event) hash-chain walk is the same body of
logic the SDK `/verify` subpath, the CLI, and the MCP server all run. This
package adds the dump-structural passes the core does not model (checkpoint
cross-check, the org-admin-reads STH + fork detection) and the full-vault
loader. The key walk is verify-core's too.

## Why

The Server signs every state transition under its vault key (ML-DSA-87 by
default, ES384 on a FIPS host; Ed25519 and ES256 on entries an earlier Server
wrote). A customer's auditor
needs an independent verifier that does not trust the Server. A report the
Server produces about itself rests on the Server being sound. This package
runs no Server code: it reads a dump the operator exports from the Server and
checks it alone, so a Server that holds no key you trust cannot make it
report a trusted verdict: that needs a `--trust-anchor` linking the signing keys
to a key you pinned.

The one thing a dump cannot tell you on its own is which keys to trust: anything
with write access to the database can add a key row and sign entries with it.
So an independent audit pins one vault key it holds or took out of band
(`--trust-anchor`), and the verifier trusts only keys that signed key
statements link to it. Without a pin a clean run still passes, flagged as not
anchored, and never reads as a trusted verdict.

## Install

The package provides the `agledger-verify` binary. An auditor running a one-off
check does not need to install anything:

```bash
npx @agledger/verify <target>
```

For repeated use, or to call it from your own code:

```bash
npm install -g @agledger/verify   # binary on your PATH
npm install @agledger/verify      # library, see "Library" below
```

Node.js 24.6.0 or newer, the first release that computes ML-DSA, the Server's
default signing algorithm. On an older Node.js `agledger-verify` reaches no
verdict: it names the running version and exits `2` without checking anything.

## CLI

```bash
agledger-verify <target>... [--trust-anchor sha256:<hex>]...
                [--distrusted-key sha256:<hex>[@<instant>]]...
                [--agent-keys <file>]
                [--federation-key <hubId>=<key>]...
                [--federation-key-history <file>]...
                [--allow-after-retirement]
                [--expected-entry-count <n>]
                [--anchor-doc <file|dir>]... [--as-of <instant>]
                [--acknowledgements <file|dir>]... [--list-anchors]
                [--checkpoints <file>]...
                [--compliance-record <file>]...
                [--report-format text|json]
                [--keys <file>] [--require-key-id <id>]
                [--require-supplied-keys]
agledger-verify <checkpoint.json> --keys <file> [--trust-anchor sha256:<hex>]...
                [--proof <proof.json> [--leaf <entry.json>]]
                [--cosign-key <witnessKeyId>=<key>]... [--require-cosignature]
agledger-verify <org-reads.json>... <checkpoints.json>... --keys <file>
                [--trust-anchor sha256:<hex>]...
```

`<target>` is auto-detected:

- a **directory** is treated as a full-vault NDJSON dump and verified with the
  streaming dump verifier (`verifyDumpStreaming`).
- a **file** is parsed as JSON; if it carries `exportMetadata` + `entries` it is
  a single `/audit-export` document and verified with the per-record export
  verifier (`verifyAuditExport` from `@agledger/verify-core`). The HTML export
  (`?format=html`) is read from the JSON export it embeds, so the saved page
  verifies as it is. For a permit (a Record of a Type whose lifecycle is
  `permit`, from Server 4.2.0) the report goes on to the permit's evidence, read off the same
  verified entries: the action digest, who asked, who decided and when, each
  use of the approval, and named checks under the names
  `GET /v1/records/{id}/permit-evidence` uses (`chain_intact`,
  `decider_is_separate`, `action_digest_consistent`,
  `redemptions_within_approval`, `redemption_numbers_complete`,
  `no_redemption_after_end`). It is the `permit` object under
  `--report-format json`. A permit's export is judged as a permit: a failed
  check reads `[FAIL]` (`verdict: "failed"`, `valid: false`) and exits `1`, on
  a chain whose every signature verifies under your pin too, and a pin that is
  not met exits `3` as on any export, with `permit.overall: "unproven"`. The
  permit's status is reported when the export's end is held, by
  `--expected-entry-count <n>` (the number of entries the Server reports for
  the record). A signed checkpoint shows the chain was at least that long, not
  that it ends there. A chain
  cut from its end still verifies entry by entry, so without either the report
  gives the status at the last entry it holds and says a later entry, such as
  a revocation, is not ruled out: `permit.status` is `null` and
  `permit.lastEntryStatus` carries that last status. An entry that ends a
  permit is a denial, a revocation, an expiry or its last redemption. A status
  is read from a chain that verifies: on one that does not, both fields are
  `null`.
- the **pages of a walk** of `GET /v1/audit-vault/export` (the bulk export) or
  `GET /v1/audit-vault/schema-chain/export`: one or more page files, JSON or
  NDJSON (`?format=ndjson`), or a directory holding them and no
  `audit_vault.ndjson`. A walk is the pages of one query, the last with a
  null `nextCursor`; save each page to its own file. Verified with
  `verifyBulkExport` and `verifySchemaChainExport` from
  `@agledger/verify-core`, which put the pages in walk order whatever the
  files are named or the order they are given in.
- several targets are read only as the pages of one walk. Record exports and
  dumps are verified one per run; a run given several of them, or a mix,
  exits `2` naming every target it refuses and every one that is missing.
- the **org-read log**, as `GET /v1/audit/org-reads` and its checkpoints serve
  it: a signed tree head, or pages of the two listings (see "The org-read
  log" below).

```bash
# Every page of the bulk export, one file each.
agledger-verify bulk-walk/ --trust-anchor sha256:<hex>
agledger-verify schema-page-1.json schema-page-2.json --trust-anchor sha256:<hex>
# Pages from a Server before 4.0.0 state no read time: give when the last page was read.
agledger-verify old-bulk-walk/ --trust-anchor sha256:<hex> --as-of 2026-12-04T17:26:00Z
```

Each page from Server 4.0.0 states the cursor it was requested with
(`exportMetadata.cursor`: null on the first page, page N's `nextCursor` on
page N+1), and pages that all state it are put in walk order by it. Pages
that state none (a Server before 4.0.0) are put in walk order by what they
hold: a bulk page by its first entry's id, a schema-chain page by its first
entry's position, and a page with no entry (a held-back retry can be one)
after the page whose `nextCursor` it carries. The JSON report's `files` lists
the files in walk order.

The report's `walk` line says whether the walk ends at a null `nextCursor`
and holds together up to it: the first page requested with no cursor, each
later one with the `nextCursor` of the page before it, no page overlapping
another, and no chain starting above position 1 on a walk with no `from`
bound. Each reason it does not is listed under it, and such a walk reads
VERIFIED, NOT ANCHORED at best, exit `3` under a `--trust-anchor`, whatever
holds its chains. The cursors are unsigned, so they catch a lost or
misordered page file. A page removed with every cursor rewritten to hide it
shows where something signed names what it held: a chain that starts above
position 1, a gap inside a chain, or a `--checkpoints` listing or
`--anchor-doc` document of a chain the walk holds no entry of. On pages that
state no cursor, only those show a missing page, and a note says so.

A walk is verified chain by chain. Each chain is verified as a per-record
export of its entries would be, with the keys every page carries merged, and
bytes that differ between pages under one id fail `EXPORT_PAGE_CONFLICT`. A
chain the walk holds from position 1 to the end of the walk gets the full
verdict. A chain it holds from a later position (a `from` filter, or a walk
begun past its first page), every chain of a walk that stops before its end
(a last page with a `nextCursor`, a held-back page, pages missing or from
another query), and every chain of a query with a `to` bound is held in part:
its entries and links are verified, and it reads VERIFIED, NOT ANCHORED at
best, exit `3` under a `--trust-anchor`. The report lists each such chain and
why. The verdict is the worst chain's. A walk of one page carries no cursor,
so the `to` bound is read from the page's `queryHash` (the hash of the
query's filter), and the report's `query` line names the filter; a page whose
query the verifier cannot establish holds every chain in part.

Each chain is verified through the last position the walk holds of it, and
the report says what holds it there: the page content, or a signed checkpoint.
`--checkpoints <file>` takes a page of `GET /v1/audit-vault/checkpoints` (or a
JSON array of its pages): each checkpoint filed under a chain the walk holds is
verified and held to the entry at its position, and a chain held from position
1 to a checkpoint's position is whole through it. In JSON each one is listed
under `chains[].heldTo.checkpoints` with its `outcome`: `agrees`, `disagrees`,
`unchecked` (signed under an algorithm this host cannot compute, so the chain
reads COULD NOT VERIFY), `not_comparable` or `not_evidence`.

On a bulk walk, a listed checkpoint or anchor document of a chain the walk
holds no entry of is held to the walk's query, and the report's `chain set`
line (`chainSet` in JSON) says what came of it. A walk under a platform key
serves every record chain and the platform-ops chain; a walk under an org
admin key serves that org's record chains, which that admin's listing
names; a `recordId` filter serves that chain alone; no bulk walk serves a
schema chain. One inside the query that verifies under a trusted key and was
signed before the read fails `CHECKPOINT_ROW_MISSING` (a listing row) or
`ANCHOR_CHAIN_CUT` (an anchor, unless an acknowledgement accounts for it).
One outside it is not compared, so a filtered walk given the full listing
reads as the chains it holds. One the walk cannot place either way (an
`agentId` or `from` filter, a checkpoint signed too close to a `to` bound,
a listing of another org) holds the walk at VERIFIED, NOT ANCHORED.

```bash
agledger-verify bulk-walk/ --checkpoints checkpoints.json \
  --anchor-doc ./anchors --trust-anchor sha256:<hex>
```

The schema chain is also held to the
org id its entries sign, to the checkpoint key derived from that org, and, on
a whole walk, to its first page's total and checkpoint.

Each page states when the Server read it, `exportMetadata.exportDate` (on
NDJSON, the metadata line's `exportDate`), taken after its entries and their
batch proofs. A batched entry served on a page with no inclusion proof is
judged against that page's own read time: written within 300 seconds before
it, the entry reads as waiting for its batch head; written earlier, it fails
`BATCH_UNATTESTED`. Pages from a Server before 4.0.0 state no read time:
`--as-of` gives the time the last page was read, and dates only the pages
that state none. With neither, every such entry fails `BATCH_UNATTESTED`, and
the report says so and names the flag. A schema-chain page that states no
read time is dated by its pages' checkpoint blocks when `--as-of` is not
given. The report's `read time` line, and `readTime` in JSON (with
`readTime.chains`), say which source dated the walk and each chain.
`--anchor-doc` compares anchor documents with the chains a walk holds (see
"The anchor bucket"). `--expected-entry-count` applies to a schema-chain walk;
`--compliance-record` applies to `/audit-export` files. A walk that holds no
entries exits `2` with the code `EMPTY_WALK` (JSON `error.code`): nothing
was verified.

A schema-chain row's payload is held to its signed statement: a payload key
the statement does not carry and the Server does not write unsigned on that
entry type fails `CHAIN_PAYLOAD_BINDING_MISMATCH`. The ones the Server writes
unsigned (`publisherId`, `compatibility`, `registeredBy`, `importedBy`, and the
digest-mismatch fields) are listed in a note as `payload.<key>`: a change to
one of them is not detected.

A result that would read trusted with nothing failed reads VERIFIED, NOT
ANCHORED (exit `3` under a pin) when something it was given cannot be judged
without more input. The report lists each such reason under
`not anchored because` with its sentence, and JSON carries them in `capped`
(`reason`, `detail`): `walk_not_read_to_end`, `chain_set_undecided`, and
`read_time_not_given` (see "The anchor bucket").

`--report-format json` emits a single JSON object (not NDJSON), including for
input errors, so a machine consumer always gets something parseable.

After a peer changes its federation key, the entries a receiver wrote before
the change seal the earlier key. Pass the peer's key history (the JSON its
`GET /.well-known/agledger-federation-keys.json` serves, no auth) with
`--federation-key-history <file>` beside the `--federation-key` you hold for
that hub: every key the history links to it through successions both keys
signed is trusted inside its window. A peer serves its key history from Server
2.2. Each message is placed by its sealed `wire.timestamp`, which the peer
signed and the receiver sealed, never by the entry's unsigned `createdAt`, with
300 seconds allowed at each edge of the window. A message the peer signed under
a key more than that after the key's retirement fails
`CHAIN_FEDERATION_WIRE_INVALID`. `--allow-after-retirement` accepts it and
counts it as after retirement, for a peer that kept signing briefly after
rotating because its process had not restarted. A key the history does not list
(one in use before a change made with neither predecessor setting) takes a
second `--federation-key` for the same hub and is trusted on its own.

On an `/audit-export` taken with `?evidence=true`, each inlined evidence body
(a completion's evidence, a dispute's filed payload) is hashed under RFC 8785
and SHA-256 and compared with the `evidenceHash` or `payloadHash` its entry
signs. An edited body fails `CHAIN_EVIDENCE_BINDING_MISMATCH`, and the
`evidence bodies` line of the report counts them. An encrypted-mode
completion signs a hash over a cleartext the export does not carry, so its
body is reported as client-hashed rather than re-bound.

`agledger-verify --version` prints the verifier's version and the
`@agledger/verify-core` it runs on, for the audit record of which verifier
produced a result.

### The org-read log

Every read an org admin makes of another party's record is a leaf of a
per-org RFC 9162 Merkle tree, and the Server signs a tree head over it. Save
the documents the API serves and verify them offline:

```bash
# One signed tree head: an item of GET /v1/audit/org-reads/checkpoints.
agledger-verify checkpoint.json --keys verification-keys.json --trust-anchor sha256:<hex>
# A read is in it: GET .../checkpoints/{id}/proof?leaf=<n>, and the row of GET /v1/audit/org-reads.
agledger-verify checkpoint.json --proof proof.json --leaf entry.json --keys verification-keys.json --trust-anchor sha256:<hex>
# Pages of both listings, in any order.
agledger-verify org-reads-*.json checkpoints-*.json --keys verification-keys.json --trust-anchor sha256:<hex>
```

- A **tree head**'s signed claim is held to the tree size, root, org, log, key
  id and `checkpointAt` served beside it, and its signature to the key
  `--keys` gives (`GET /v1/verification-keys`, required: a tree head carries
  no key), walked from `--trust-anchor` and placed in the key's window at
  `checkpointAt`. `--distrusted-key` applies as on an export.
- An **inclusion proof** (`--proof`) is held to that tree head (index, tree
  size, root) and its audit path walked from the leaf to the signed root.
  `--leaf` takes a row of `GET /v1/audit/org-reads`, or a page holding the row
  at the proof's index: the listing serves no envelope, so the row's leaf
  hash is placed in the tree and its other columns (record, reader, time,
  context) are bound to nothing signed, as the report says. A dump's
  `org_admin_reads` row saved as JSON carries its envelope: its leaf hash is
  recomputed from those bytes, its signature verified, and its columns held
  to its signed claim. Its `read_at` is stamped when the row is written,
  after the claim was signed (seconds after, on a large batch read), so it
  is held to be no more than 300 seconds before the signed `iat`, as the whole
  dump holds it.
- A **walk** of the listing pages recomputes the root of every tree head the
  leaves reach from index 0 and holds it to the signed root. The report names
  the largest tree head that holds the leaves (`held to`) and the leaves after
  it that only the listing holds.
- A **witness co-signature** is verified over the tree head's envelope bytes
  (the decoded `coseSign1Base64`) under the key `--cosign-key
  <witnessKeyId>=<base64 SPKI>` gives, read as hex or base64.
  `--require-cosignature` fails a tree head without one.

The exit codes below apply. `--report-format json` prints verify-core's result
with a `kind` of `org-read-checkpoint`, `org-read-proof` or `org-read-log`.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Verified. No failures. The verdict says whether the keys were anchored: `trusted` with a `--trust-anchor`, `unanchored` without one. |
| `1` | Verification FAILED. The chain, log, or key statements do not hold up, or a permit's entries say something its approval does not cover. |
| `2` | No verdict. The input was missing, unreadable, or malformed (a mistyped pin included), an export walk held no entries, or the command ran on a Node.js older than 24.6.0, where it checks nothing and says so first (JSON `error.kind` is `runtime`). |
| `3` | Not anchored. A `--trust-anchor` was given and the run did not anchor to it: nothing failed, but the pin was not met, as with an export from another Server than the one pinned, or one that carries its own keys and nothing signed by the pinned one. A pinned run whose entries rest on an Ed25519, ES256 or ES384 key no history seal covers ends here too (see "History seal"), and so does a pin held since before the Server moved to ML-DSA, when everything verifies with the key it handed over to pinned as well (see "A pin held since before the upgrade"). The JSON `verdict` is `unanchored`. An export walk that holds a chain only in part, or a chain whose entries all still wait for their batch head, ends here too; the report lists each such chain. So does a result held at not anchored for a reason the report lists under `not anchored because` (JSON `capped`): a walk that does not end at a null `nextCursor` or shows a page missing (`walk_not_read_to_end`), a chain set the walk cannot place (`chain_set_undecided`), or an anchor above the last entry held with no `--as-of` (`read_time_not_given`). |
| `4` | Could NOT verify. The input was read, this host refused to compute some of its signatures under algorithms this verifier supports, and it would be valid if the checks this host refused had verified; no entry was refuted. Under a pin this host computes, a key is trusted only through signatures this host computed (see "Verifying on a FIPS-locked host"). The JSON `verdict` is `unverifiable`. |

`1` and `2` mean opposite things, so treat only `1` as evidence of tampering.
`3` is neither: the run found no failure, but you asked for a pin and it did
not hold. `4` is neither: nothing was found wrong, and the signatures this host
refused were not verified, so this is not a verified result, and the same input
needs a run on another host. An audit gate wired to "nonzero means the chain is
broken" will otherwise raise a tamper alarm over a mistyped path. A gate that
needs a trusted verdict reads `verdict` from `--report-format json`, or passes
`--trust-anchor`.

### Anchoring keys

A vault key is trusted only when signed **key statements** link it to a key you
pinned. The dump carries them in `vault_key_statements.ndjson`: a genesis for
the install's first key, a succession signed by the old key and the new one at
each rotation, a closure at each retirement. A database writer can add a key
row; unless it also holds the private half of a key you trust, it cannot add a
statement, because every link is a signature it does not hold. Pin the SPKI
digest of a vault key taken out of band: the installer prints the first key's,
and the Server's `signing-key-digest.js` derives one from any key you hold.

```bash
agledger-verify ./dump --trust-anchor sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e
```

`--trust-anchor` is repeatable. The statements are walked in the dump's write
order (`created_at`, then row id), the rule the Server applies to its own
registry, and each anchored key is held to the window its statements sign
rather than to the registry columns. A row signed by a key the walk does not
reach fails, with the code the Server's own scan reports for it:

| Row | Code |
| --- | --- |
| chain entry | `CHAIN_SIGNING_KEY_UNANCHORED` |
| vault checkpoint | `CHECKPOINT_KEY_UNANCHORED` |
| read-log leaf | `TENANT_READ_KEY_UNANCHORED` |
| read-log tree head | `TENANT_CHECKPOINT_KEY_UNANCHORED` |

Findings about the statements themselves fail the dump too, and are listed
under `key anchoring` in the text report and in `keyTrust.findings` in JSON:
`KEY_STATEMENT_INVALID` (a statement that does not verify or disagrees with
what it is filed under), `KEY_CLOSURE_INVALID` (a retired key with no closure
that counts, or a closure by a key the walk reaches but does not anchor that
retires an anchored key earlier, or with force, than any published closure, as
the Server's scan grades it), and `CHAIN_KEY_WINDOW_DRIFT` (a registry column
that differs from the signed window). A key reached only through a statement
this host cannot compute (Ed25519 history on a FIPS host) is `undecided`, and
what it signed is `CHAIN_UNSUPPORTED_ALGORITHM`, not tamper (see "Verifying on
a FIPS-locked host").

When a key has leaked, pass each entry of the operator's
`VAULT_DISTRUSTED_KEYS` as a `--distrusted-key`: `sha256:<hex>`, optionally
`@<RFC 3339 instant>`, one flag per key. What such a key stored from that
instant on (or, with no instant, from the retirement a trusted key signed for
it) counts for nothing. On an export file, a key statement such a key signed
counts for nothing at any instant, because the write times an export carries
are not signed. A dump's write times are read as the Server reads them, which
holds only for a dump taken from the Server itself. Entry `createdAt` is not
signed either, so the holder of a leaked key can still sign entries dated
before its cutoff, and no offline verifier can tell those from history inside
the key's legitimate window. It needs a `--trust-anchor`.

A Server 2.0 or later lists a key its `VAULT_DISTRUSTED_KEYS` names with
`distrustedFrom`, the entry's instant, in an export's `signingKeyWindows`, and
where that instant is earlier than the retirement the key's closures sign, it
lists the key retired at that instant. A run not given the same entry still
fails `CHAIN_KEY_WINDOW_DRIFT` on that window (`KEY_CLOSURE_INVALID` where no
closure retires the key), but the finding names the entry the listing says the
Server applied, as `--distrusted-key sha256:<hex>@<distrustedFrom>`, and says
so when the entry you gave carries another instant; one at an earlier instant
draws no finding on the window and is said in a note, though entries the key
signed after that instant still fail. The listing is the Server's unsigned
word, so confirm the instant with its operator before passing that entry.
Findings and notes name the flags in text and JSON alike, where the library
result names verify-core's options (`distrustedKeys`, `trustAnchors`).

```bash
# Pinned on the key that succeeded the leaked one.
agledger-verify ./dump --trust-anchor sha256:3f8077ed9d166e62a98b87ac78e44565cdde3c587ccb3d18bc63ddb42fb1f675 \
  --distrusted-key sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e@2026-09-30T22:06:09Z
```

A dated entry may sit beside a `--trust-anchor` for the same key, which is
how the Server's key-compromise runbook keeps a leaked key's history: the pin
vouches for what the key stored before the instant, and the entry withdraws
what it stored from then on. An entry with no instant beside a pin for the
same key is refused, as the Server refuses to start with that pair.

```bash
# The leaked key stays pinned for its history before the instant.
agledger-verify ./dump \
  --trust-anchor sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e \
  --trust-anchor sha256:3f8077ed9d166e62a98b87ac78e44565cdde3c587ccb3d18bc63ddb42fb1f675 \
  --distrusted-key sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e@2026-09-30T22:06:09Z
```

On a dump, what a distrusted key signed outside its trust (from its instant
on, or at any time when no pin reaches it) but stored before a key the walk
trusts retired it is **accounted for**, as the Server's vault scan lists it in
`distrustedEntries`: the distrust entry and that retirement account for it.
It is listed, it is not verified, and it fails nothing, so a dump whose only
such items are accounted for passes with exit `0`. The text report lists the
chain entries under `audit_vault chain` as `accounted for` with the code
`CHAIN_SIGNED_BY_DISTRUSTED_KEY`, and the key statements under `key
anchoring`. In JSON they are `vault.accounted` (capped at 1000, as
`vault.failures` is) with the true total in `vault.accountedCount`, and
`keyTrust.accounted`. Each entry carries `code`, `chain` (`record`, `admin` or
`schema`), `recordId`, `orgId`, `scopeId`, `position`, `keyId` and `detail`.
Accounted entries do not count toward `vault.signedEntries`.

Vault checkpoints, read-log leaves and read-log tree heads are set aside by
the same rule, as the Server's scan lists them in `distrustedCheckpoints` and
`orgAdminReads.distrustedEntries`. A row set aside is never evidence: no chain
is compared with a checkpoint set aside, no root is compared and no fork is
read from a tree head set aside, so whoever holds the leaked key cannot use
one to raise a finding on an intact chain or log. A leaf set aside keeps its
index, hash and claim checks. The text report lists them as `checkpoints set
aside` under `audit_vault chain` and `accounted for` under `org_admin_reads
chain`. In JSON they are `vault.accountedCheckpoints` (the entry shape above,
`position` being the checkpoint's) with `vault.accountedCheckpointCount`, and
`orgAdminReads.accounted` (`code`, `orgId`, `kind` `leaf` or `checkpoint`,
`at` the leaf index or tree size, `keyId`, `detail`) with
`orgAdminReads.accountedCount`. Two findings keep that from hiding a chain: a
record or platform-ops chain with no entry in the dump whose only checkpoints
are set aside is `CHECKPOINT_ACCOUNTED_ONLY`, and more than 1000 checkpoints
set aside above the newest one that is not is
`CHECKPOINT_ACCOUNTED_RUN_EXCEEDED`.

Anything the key signed after that retirement, or under a distrusted key no
trusted key has retired, still fails. An export file has nothing accounted for:
such entries and statements fail there, as they do in the Server's export.

A malformed pin or distrusted key, a key named twice, `--distrusted-key`
without `--trust-anchor`, a pinned key distrusted with no instant, and a target
that does not exist are each refused with exit `2` before anything is read; the
library throws `TypeError` for the same inputs, before it reads the directory,
and for an option `verifyDump` does not read. The `agledger-verify` command of
the Python `agledger` package (`pip install 'agledger[verify]'`) and the
`agledger verify` command of `@agledger/cli` refuse them with the same words
and the same code.

Without a pin nothing is anchored. The chains are still checked against the
dump's own `vault_signing_keys`, so tampering that leaves the keys alone is
still found and a clean dump still passes, but a key written into the database
alone would pass too. The report flags it:

- text: the headline is `[VERIFIED, NOT ANCHORED]`, followed by lines saying
  this is not a trusted verdict and how to get a pin from the operator, and
  `key anchoring` reads `NOT RUN` (a trusted pass is `[PASS]` and a failure
  `[FAIL]`, each with one line saying what it means);
- JSON: `ok` is `true`, `verdict` is `"unanchored"` (`"trusted"`,
  `"unverifiable"` and `"failed"` are the others), `keyTrust.status` is
  `"no_anchor"`, and `vault.optionalChecks.key_anchoring` is
  `"skipped_no_input"`;
- exit code `0`.

An `/audit-export` file reads the same way (`verdict` beside verify-core's
result in JSON). The flags apply to it too, and its statements come from
`exportMetadata.signingKeyStatements` plus any `statements` on keys passed
with `--keys`.

### Verifying on a FIPS-locked host

The verifier computes signatures through the host's Node.js runtime. An
active OpenSSL FIPS provider carries no EdDSA, so on such a host an Ed25519
signature cannot be computed; a Node.js build without ML-DSA cannot compute an
ML-DSA one; and an algorithm this build does not implement cannot be computed
anywhere. Each such signature is `CHAIN_UNSUPPORTED_ALGORITHM`, which is not a
failed signature: it was never checked.

When this host refused signature checks under an algorithm this verifier
supports, the verifier runs the same input again with the same options, as
though those checks had verified. If that run passes, the run is
unverifiable: the headline is `[COULD NOT VERIFY]`, the JSON `verdict` is
`"unverifiable"` with `ok` (or `valid` for an export) `false`, and the exit
code is `4`. Every failure is still listed, and `uncomputable` gives the count
(key statements included), the algorithms with their cause, `consequences`
(the codes of the other findings), and `assumed`, which says what that second
run took as verified:

- **`"data"`: a `--trust-anchor` this host computes was given** (it names a
  key in the input whose algorithm this host computes). Under a pin this host
  computes, a key is trusted only through signatures this host computed: the
  second run assumes only the refused signatures over data (entries, batch
  heads, checkpoints, receipts, agent signatures, peer messages, history
  seals), never a key statement's refused half: a succession with one half
  this host refused carries only the edge whose own half this host computed,
  out of a key already trusted. The text says that nothing was found wrong,
  that only signatures over data were left unchecked, that this is not
  evidence of tampering and not a pass, and to re-run on a host whose runtime
  computes the algorithm. Entries re-signed under another key, with a forged
  succession whose Ed25519 half this host cannot check, read `[FAIL]`, exit
  `1`.
- **`"data-and-key-statements"`: no such pin** (none given, or only pins of an
  algorithm this host refused, such as the Ed25519 pin from before a move to
  ES384 on a FIPS-locked host). This host cannot establish any key itself, so
  the second run assumes the key statements it could not check too, and the
  result reads the same for an input and a forgery of it. The text says only
  that no signature was verified under an established key and that this is
  not a pass, names the pin given
  and its algorithm (`uncomputable.anchorAlgorithms`) or that none was given,
  marks the other findings as resting on key statements this host could not
  check, and names the two ways out: pin the Server's current key of an
  algorithm this host computes (confirm it with the Server's operator), or run
  the verification on a host whose runtime computes the algorithm. A pin that
  names no key in the input anchors nothing on any host and reads the same
  way here (`uncomputable.pinUnmet: true`), where a host that computes
  everything reports it as not anchored, exit `3`.

A Server that moved from Ed25519 to ES384 keeps its Ed25519 history. On a
FIPS-locked host that history reads `[COULD NOT VERIFY]`, exit `4`, under
each pin and with none. Under the ES384 pin the ES384 key reaches the Ed25519
key through its own half of their succession, which this host computed, so
only the Ed25519 entry signatures are assumed (`"data"`). An earlier Ed25519
key, reached from the later one only through a half this host refused, is not
established on this host: where it signs entries the run reads `[FAIL]`, and
the report names it; pinning it beside the ES384 key, once confirmed with the
operator, establishes it. On a host that computes Ed25519 the same input
reads `[PASS]` under each pin. The dump and the
export are portable and the verification is offline: copy them to a host
without the restriction and run again there.

Nothing else is assumed in the second run. A hash mismatch, a signature that
was checked and did not verify, a count that does not hold, a read-log break,
or a check under a key of a type this verifier cannot compute (an unrecognized
key type, or ES512 or ES256K, which the input alone asserts) still fails, and
makes the run `[FAIL]`, exit `1`. Checks that need no computation run before
the host is asked whether it computes the algorithm, so they read the same on
every host: a signature of the wrong length is `CHAIN_SIGNATURE_INVALID`, an
all-zero one is the unsigned sentinel, and a row written after its key retired
reads as expired, whether or not this host could establish the key. A failed
run names as "broken at" the first failure that is not a check this host could
not compute, and sums those up on their own line.

The verdict is reserved for a refusal the verifier establishes on this host
itself: it tests each algorithm it supports against a known answer, and
nothing in the dump or export can change that result. So on a host that
computes every algorithm this verifier supports, the second run never starts
and no input reads `[COULD NOT VERIFY]`.

### History seal

A Server that moves to ML-DSA keeps the records its Ed25519, ES256 or ES384
keys signed. When it retires such a key from a process that signs with ML-DSA,
it writes one history seal: an ML-DSA signature over an RFC 9162 Merkle root
with one leaf per chain, each leaf that chain's tip at the retirement (chain
key, tip position, tip entry hash). The retirement waits out every write under
the retired key first, and the closure that retires the key and the seal name
each other. A dump carries the seals in two files, read when present:

| File | One line per |
| --- | --- |
| `vault_history_seals.ndjson` | seal: `id`, `retired_key_id`, `signing_key_id`, `tree_size`, `root_hash`, `cose_sign1`, `created_at` |
| `vault_history_seal_leaves.ndjson` | chain in the dump, per seal: `seal_id`, `leaf_index`, `chain_key`, `chain_position`, `entry_hash`, `audit_path` |

A leaf's `chain_key` is the record id for a record chain, the uuid the Server
derives for a schema chain (the one its checkpoints are filed under), and
`00000000-0000-0000-0000-000000000000` for the platform-ops chain.

With a `--trust-anchor` that reaches an ML-DSA key, every entry and vault
checkpoint a classical key signed is held to the seal that covers that key:

- the seal verifies under an anchored ML-DSA key inside that key's window, and
  it and the closure name each other (`HISTORY_SEAL_INVALID` otherwise);
- the chain's leaf reaches the signed root, and the entry the dump holds at the
  sealed position is the one the leaf names (`HISTORY_SEAL_INVALID`);
- the row sits at or below the sealed position (`HISTORY_SEAL_EXCEEDED`);
- the seal has a leaf for the chain (`HISTORY_SEAL_MISSING_CHAIN`).

The ML-DSA-signed root, through the hash chain below each sealed tip, is then
what vouches for those rows, so a chain rewritten and re-signed under the
classical key no longer matches its leaf. The seal that covers a key is its
own; a key retired before any seal was written is held to the first seal
written after its retirement, since every seal covers every chain's tip. The
report's `history seal` line counts the sealed and unsealed entries and the
seals (`vault.sealedEntries`, `vault.unsealedEntries`,
`vault.historySealCount` in JSON).

**Unsealed keys.** A classical key no seal covers (it still signs between the
succession and its retirement, or the dump carries no seal for it) leaves its
entries valid, resting on their classical signatures alone. Such a dump reads
`VERIFIED, NOT ANCHORED` (JSON `verdict` `unanchored`, exit code `3`), never
trusted, and the report names each key with what seals it
(`vault.unsealedKeys`): retire the key on the Server and take the dump again.

**Which key to pin.** An ML-DSA key is reached only through an ML-DSA
signature. Pin the newest ML-DSA vault key: from it the walk reaches every
key before it, through each succession's ML-DSA half, except past a key
retired with `force`, which voids every edge out of that key. Where the
history holds a forced retirement, pin the key it retired as well, once you
have confirmed it with the Server's operator. A walk pinned to a
classical key stops there, holds nothing to a seal, reads the entries under
later ML-DSA keys as unanchored, and says in a note under `key anchoring`
which key to pin.

**A pin held since before the upgrade.** A pin taken while the Server signed
with Ed25519, ES256 or ES384 does not reach the ML-DSA key it handed over to,
so the ML-DSA key, what it signed and the retirement it signed for the old key
read as not anchored (`CHAIN_SIGNING_KEY_UNANCHORED`, `KEY_CLOSURE_INVALID`).
When the same input verifies with the handed-over key pinned as well, nothing
else is wrong: the headline is `[NOT ANCHORED]` with a sentence saying so, the
key anchoring section lists the key under `handed to`, the findings are listed
as following from the old pin, and the exit code is `3`. In JSON, `verdict` is
`unanchored`, `ok` or `valid` stays `false`, and `keyTrust.successorPins`
names the keys. Confirm the Server's current pin with its operator before
using it, since the key named comes from the artifact, and run again with it.
Anything else wrong beside the old pin still reads `[FAIL]`, exit `1`.

A Server that signs with ES384 throughout (a FIPS host) writes no seal, and a
run with no `--trust-anchor`, or one whose walk reaches no ML-DSA key, is held
to none.

### Vault size

`audit_vault.ndjson` is streamed and verified one chain at a time, so a dump is
bounded by disk rather than by memory. Peak memory is the largest single chain,
not the vault; disk must hold the dump itself.

Failure lists are capped at 1000 entries per section, with the true
total in `failureCount` and a `... and N more not shown` line in the
text report. A systemic problem on a large vault produces one failure per
entry, so the text report shows the first of them and the count.

### Supplied keys for an export

Without `--keys`, an `/audit-export` file is verified against the signing keys
carried inside that same export. `--keys` supplies them from elsewhere, and
`--require-supplied-keys` refuses the export's own:

```bash
# The raw response envelope is accepted as-is; .data is unwrapped, and the
# key statements it carries are walked with the export's.
curl -s https://ledger.example.com/v1/verification-keys > keys.json

agledger-verify export.json --keys keys.json --require-supplied-keys \
  --trust-anchor sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e
```

Where a key came from is not whether it is trusted: keys fetched from the
Server come from the same database an attacker would write to. The report's
`key provenance: supplied=N embedded=M` line says where each key came from, and
only the `--trust-anchor` walk says a key is trusted.

`--keys` accepts a `{keyId: SPKI-DER-base64}` map, a
`[{keyId, publicKey, ...}]` list, or the raw `GET /v1/verification-keys`
response envelope. `--require-key-id <id>` additionally rejects an
otherwise-valid export signed by a retired or unexpected key. The key-policy
flags apply to `/audit-export` files and export walks, and `--keys` to the
org-read log as well; a dump directory carries its own signed key history
(`vault_signing_keys.ndjson` and `vault_key_statements.ndjson`) and rejects
them.

### The anchor bucket

A Server with anchoring on writes each checkpoint to its anchor bucket, once
per position for the life of the install, at
`vault-anchors/<instanceId>/<chainKey>/<chainPosition>.json`. The bucket sits
outside the database, so it holds the chain to what the Server signed even
after the database was restored or rewritten. `--anchor-doc` reads its
documents, a file or a directory walked for `.json` files, and compares each
with the chain its checkpoint signs:

```bash
aws s3 cp --recursive s3://<bucket>/vault-anchors/ ./anchors

# A dump carries no read time: give the time it was taken.
agledger-verify ./vault-dump-2026-12-04-093000 --anchor-doc ./anchors \
  --as-of 2026-12-04T09:30:00Z --trust-anchor sha256:<hex>

# A record export: give the time you read it.
agledger-verify export.json --anchor-doc ./anchors \
  --as-of 2026-12-04T09:31:00Z --trust-anchor sha256:<hex>

# An org admin's export walk: give the time the last page was read,
# and the org's listing of GET /v1/audit-vault/checkpoints.
agledger-verify bulk-walk/ --anchor-doc ./anchors --checkpoints checkpoints.json \
  --as-of 2026-12-04T09:32:00Z --trust-anchor sha256:<hex>
```

A copy of the bucket holds every org's chains and an anchor document names
no org, so the org's checkpoint listing is what tells the verifier which of
those chains are this org's; without it, a walk not shown to be under a
platform key reads VERIFIED, NOT ANCHORED (`chain_set_undecided`).

A directory given to `--anchor-doc` that holds no `.json` file is exit `2`:
it was given, and no anchor document was read. A copy of the bucket holds a
document for every chain, so the documents of chains the artifact does not
hold are counted on one line; `--list-anchors` lists each.

Only the signed checkpoint inside a document is evidence. A document is
compared when that checkpoint verifies under the artifact's keys, anchored
like its entries' keys when you pin, with its signed `iat` inside the key's
window (300 seconds of skew at each edge). It then reads:

- **agree**: its signed tip is the entry the artifact holds at that position.
- **disagree**, exit `1`: `ANCHOR_CHAIN_CUT` when the position is above the
  last entry, `ANCHOR_CHAIN_REWRITTEN` when the entry there differs,
  `ANCHOR_FORK` when two documents sign different tips for one position.
  Where more than one applies to a chain, the first failure reported is an
  acknowledgement that does not verify, then a fork, then a cut or a
  rewrite.
- **accounted**: a disagreement an acknowledgement of lost history covers: a
  RESTORE_EPOCH entry on the platform-ops chain, written by
  `POST /v1/admin/vault/rewind/acknowledge` and signed after the anchor, whose
  signed `coveredFindings` name the chain with `lo < position <= hi`. A dump reads
  these from its own platform-ops chain, verified with their links. An export
  lists the ones naming its chain (`checkpointEvidence.acknowledgedRewinds`)
  and each is verified from its own envelope; its link in the platform-ops
  chain is established by a dump of that chain.
- **not comparable**, with its reason, for everything else: a file that is no
  anchor document, a SCITT tree-head anchor, a checkpoint of a chain the
  artifact does not hold, or one that is unsigned, signed by an unknown,
  unanchored or distrusted key, outside its key's window, or whose signature
  fails. These change no verdict. An anchor signed after the read time is
  listed and not judged, since it may cover entries written later.

The read time is the one you give with `--as-of`, less one second. Without
it, an export or a walk is judged through the read time it states about
itself (an export's `checkpointEvidence.anchorsJudgedThroughIat`, a walk's
latest page `exportDate`), and a dump through none. Those times are unsigned,
and moving one earlier would set aside an anchor that shows a cut. So an
anchor whose checkpoint verifies and signs a position above the last entry
held, set aside on the artifact's own read time or with none, holds the
result at VERIFIED, NOT ANCHORED (exit `3` under a pin), listed under
`not anchored because` as `read_time_not_given`. Give `--as-of` to judge it:
signed before your read time, it fails `ANCHOR_CHAIN_CUT` unless an
acknowledgement accounts for it; signed after, it is set aside. A read time
the artifact states (`exportMetadata.exportDate`,
`checkpointEvidence.evidenceReadAt`, `anchorsJudgedThroughIat`) earlier than
the signed `iat` of an entry or checkpoint it holds fails
`EXPORT_READ_TIME_INVALID`, exit `1`. An `--as-of` earlier than the signed
`iat` of an entry or checkpoint the artifact holds (a dump, an export or a
walk) is exit `2`, naming it.

A dump scoped to one org holds no platform-ops chain. The report says so: no
acknowledgement accounts for anything there, and an anchor of a chain outside
the dump reads `chain_not_held`. An anchor whose signature this host refuses
to compute (an Ed25519 key on a FIPS-locked host) is evidence neither way and
reads exit `4` when nothing else fails. The bucket key each document was
stored under is read from its path, and the document must name it. A plain
sync copies the current version of each key: fetch every object version to
see a fork. Two copies of a bucket that hold one object key (a fork) are read
with one `--anchor-doc` per bucket directory.

On an export walk, anchors are judged through the latest page's read time
(`exportMetadata.exportDate`) less one second; `--as-of` dates the pages that
state none, as on a dump. A schema-chain
walk that applies its first page's checkpoint block judges through that
block's `anchorsJudgedThroughIat` and reads the acknowledgements it lists. A
chain the walk holds in part is judged only at the positions it holds: an
anchor outside them reads `chain_held_in_part`, and two anchors of one
position over different tips still fail `ANCHOR_FORK`. A bulk walk under a
platform key holds the platform-ops chain; when it holds that chain whole, its
RESTORE_EPOCH acknowledgements account for what they cover, and otherwise the
report says no acknowledgement is in reach. A bulk page from Server 4.0.0
carries the acknowledgements naming the chains on it
(`exportMetadata.acknowledgedRewinds`), served to every caller, so an org
admin's walk accounts for an acknowledged rewind on its own; the report's
lost-history line names where each came from. Its unsigned `coveredRanges`
are held to its signed `coveredFindings` for the chains on that page, as on
an `/audit-export`: one that differs fails `REWIND_ACKNOWLEDGEMENT_INVALID`
and covers nothing.

`--acknowledgements <file|dir>` gives acknowledgements the artifact does not
carry, to an `/audit-export` file or an export walk: a record export (its
`checkpointEvidence.acknowledgedRewinds`), the pages of a bulk walk under a
platform key (the RESTORE_EPOCH entries of its platform-ops chain), or a JSON
array of `acknowledgedRewinds` items; a directory is read for `.json` files.
Repeatable. Each is verified from its own envelope and only its signed
`coveredFindings` are read; each is counted once beside those the artifact
carries. A `GET /v1/admin/vault/rewind` response carries no signed entry and
is exit `2`. A dump holds the platform-ops chain itself, so the flag does not
apply to one.

```bash
agledger-verify bulk-walk-org-admin/ --anchor-doc ./anchors --checkpoints checkpoints.json \
  --acknowledgements record-export.json --as-of 2026-12-04T09:32:00Z \
  --trust-anchor sha256:<hex>
```

`--compliance-record <file>` takes the response of
`GET /v1/records/{id}/compliance-records/{complianceRecordId}` (or an array,
or the list response) beside an `/audit-export`. Each is bound by its id to the
`COMPLIANCE_ATTESTATION` entry that names it: its attestation must hash, as
SHA-256 over RFC 8785, to the `contentHash` the entry signs
(`CONTENT_HASH_MISMATCH`), and its record, type, attester and time must be the
signed ones (`CONTENT_FIELD_DRIFT`). A record of this record that no entry
names is `CONTENT_ROW_UNSIGNED`. The export's own `integrity.contentBinding`
is printed beside each entry as the Server's unsigned answer, outside the
verdict.

### Agent signatures

An agent that authenticates with an ephemeral cert can sign each request body
it sends. The Server checks that signature, then seals it into the chain entry
as `predicate.on_behalf_of.agent_signature`, beside the RFC 7638 thumbprint of
the cert's public key. The envelope signature covers it as the Server wrote it.
To check that the agent itself signed, without taking the Server's word for it,
the signature is re-verified offline under the cert's public key.

Where that key comes from depends on what you are verifying:

- **A dump not scoped to one org** carries it. The Server records every cert
  it issues as an `EPHEMERAL_CERT_ISSUED` entry on the platform-ops chain, and
  that entry signs the cert's `publicKeyJwk` beside its
  `publicKeyThumbprint`. The verifier takes each such key once the
  platform-ops chain has verified clean (hash chain, vault signatures and
  checkpoints) and only from an entry whose vault signature checked, so it
  uses no key the vault key did not sign. No flag is needed.
- **An org-scoped dump** (one the Server exported for a single org) leaves the
  platform-ops chain out, and **a per-record `/audit-export`** does not
  include it either. Neither carries cert keys.
- **A cert whose issuance entry carries only its thumbprint** has no key in
  the dump.

For the last two cases, pass the keys:

```bash
agledger-verify ./dump --agent-keys agent-keys.json
agledger-verify export.json --agent-keys agent-keys.json
```

They come from the agent: the `publicKeyJwk` it sent to
`POST /v1/auth/oidc/cert`, which is also the `cnf.jwk` claim inside the
`certJws` it got back. On a dump they are used beside the keys the dump
signs. A cert key is ML-DSA-87, ML-DSA-65 or P-384, or Ed25519 for a cert
issued before Server 4.0.0. The file holds one JWK, a list of them, or a
`{"keys": [...]}` JWK Set, and any entry may wrap its key as
`{"publicKeyJwk": {...}}`:

```json
[
  { "publicKeyJwk": { "kty": "EC", "crv": "P-384", "x": "qc7r...", "y": "Xk2f..." } },
  { "publicKeyJwk": { "kty": "AKP", "alg": "ML-DSA-87", "pub": "mV3t..." } },
  { "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519", "x": "BKOgK3KibE8BZH8SXTX9dmAXcwgocTMHIv-R_eRB2lo" } }
]
```

A key is matched to an entry only through the thumbprint that entry signed, so
a key for some other cert matches nothing, and where the file came from needs
no trust. The report gives `present` (entries carrying an agent signature) and
`verified` (those re-checked and found good), and says whether the check ran at
all: in the text report on the `agent sigs` / `agent signatures` line, in JSON
as `optionalChecks.agent_signature` and `agentSignatures` (under `vault` for a
dump, beside `certKeysFromChain`, the number of cert keys the dump signed).
`present > verified` on a passing report means some signatures name a cert
whose key was not at hand, never that they failed. One that does not verify
fails `CHAIN_AGENT_SIGNATURE_INVALID`. With no key for any of them the check
is reported as not run and no verdict changes. The text line reads `all
re-verified` only when every agent signature on the chain was; otherwise it
says how many were NOT verified and why, including when none of the supplied
keys matches a sealed cert thumbprint. A file that holds no keys, or
anything that is not an agent cert key JWK, is exit `2`.

## Library

```ts
import { verifyDumpStreaming } from '@agledger/verify';

const report = verifyDumpStreaming('/path/to/dump', undefined, {
  trustAnchors: ['sha256:15d63684b387235c47fe3a81e3004b928f4ea535236a2c1b47465ce5fdd7ce0e'],
});
console.log(report.verdict); // 'trusted' | 'unanchored' | 'unverifiable' | 'failed'
if (report.verdict !== 'trusted') {
  console.error(JSON.stringify(report, null, 2));
  process.exit(1);
}
```

`ok` is false whenever anything failed: on `failed`, on `unverifiable`, and on
a pinned `unanchored` whose pin was not met or predates the move to ML-DSA.
Without `trustAnchors` a clean dump is `unanchored`, with `keyTrust.status`
`no_anchor`: a pass, not a trusted one. `distrustedKeys` takes the
`VAULT_DISTRUSTED_KEYS` entries, as strings or parsed. A malformed anchor or
distrusted key throws `TypeError`, as do `distrustedKeys` without
`trustAnchors` and a pinned key distrusted with no instant, each before the
directory is read. A dump's accounted entries are in `report.vault.accounted`
(`AccountedEntry`, with `ACCOUNTED_ENTRY_CODE` as their code) and
`report.vault.accountedCount`.

To supply cert keys the dump does not sign itself, add them to the options:

```ts
import { verifyDumpStreaming } from '@agledger/verify';

// The agent's own publicKeyJwk, as it sent it at cert exchange.
const agentKey = { kty: 'EC', crv: 'P-384', x: 'qc7r...', y: 'Xk2f...' } as const;
const report = verifyDumpStreaming('/path/to/dump', undefined, { agentKeys: [agentKey] });

console.log(report.vault.optionalChecks.agent_signature); // 'applied' once a key matched
console.log(report.vault.agentSignatures); // e.g. { present: 12, verified: 6 }
```

Each `agentKeys` entry is a bare JWK or one wrapped as
`{ publicKeyJwk: {...} }` beside its `certId`, as an agent records it; only the
JWK is read.

### Messages from a federated peer

A Server that peers with another seals each message it accepts from that
peer on the chain entry it writes for it (`payload.wire` on its
`FEDERATION_*` entries): the body as the peer signed it, the peer's registered
key, the hub ids, the body hash, the timestamp, the nonce and the signature.
Every sealed message is held to its body hash and to the entry that carries
it on every run. To also check what the peer asserted, pass the peer's
federation key, which its operator gives you, once per peer. The key is
ML-DSA-87 or ES384 as base64 SPKI DER, or the Ed25519 key of a Server before
4.0.0 (base64 SPKI DER, or base64 of the raw 32 bytes the handshake
registered):

```bash
agledger-verify ./dump --federation-key hub-b=MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE...
agledger-verify export.json --federation-key hub-b=MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE...
```

A sealed signature that does not verify under that key, a sealed key that is
not the one you were given, a body that no longer hashes to what was signed, or
an entry that asserts a state the sealed body does not carry fails
`CHAIN_FEDERATION_WIRE_INVALID`. The report counts the messages under
`federationWire` (`present`, `verified` under a key, and `failed`); a message
from a hub you gave no key for is hashed and matched to its entry but its peer
signature is not checked, which the text report says. In code, pass
`federationKeys` (`{ [hubId]: key }` or `[{ hubId, publicKey }]`) to
`verifyDumpStreaming`, `verifyDump` or `verifyAuditExport`, and
`allowAfterRetirement: true` for what `--allow-after-retirement` does.

`verifyDumpStreaming` is the one to reach for: it streams `audit_vault.ndjson`
instead of materializing it. `loadDump` + `verifyDump` produce
the same report, but they hold every row, so keep them for dumps small enough
to fit in heap.

`walkDumpKeys` runs the key walk on its own, and `verifyVaultChains` /
`verifyOrgAdminReadsChains` take its result. The shared core's per-record
export path and the low-level primitives (`verifyAuditExport`, `verifyChain`,
`computeKeyTrust`, `orgReadLeafHash`, `orgReadMerkleRoot`,
`verifyOrgReadInclusion`, `verifyCoseSign1`, and others) are re-exported so a
caller need not add a second dependency.

## What is verified

- **`audit_vault` per-record chain** (via `verify-core`): chain_position
  monotonicity, payload_hash = sha256(cose_sign1), previous_hash linkage, the
  signed COSE protected-header chain-claim cross-check, the envelope
  signature (ML-DSA, ES384, ES256 or Ed25519, dispatched from the trusted key
  material), or for an entry signed in a batch its inclusion proof and the
  signed batch head,
  plus the input-gated checks: binding-integrity
  (`CHAIN_PAYLOAD_BINDING_MISMATCH`, which also holds a row copy of
  `on_behalf_of` or `traceparent` to the value the entry signed), OIDC-actor
  cross-check (`CHAIN_OIDC_ACTOR_MISMATCH`), actor attribution
  (`CHAIN_ACTOR_ATTRIBUTION_MISMATCH`: the `actor_key_id`, `actor_role` and
  `actor_owner_id` a report displays against the actor claim the entry signed),
  temporal key-validity (`CHAIN_KEY_NOT_YET_ACTIVE` before the key's
  activation, `CHAIN_KEY_EXPIRED` after its retirement, against the signed
  window once anchored), key anchoring (`CHAIN_SIGNING_KEY_UNANCHORED`), the history seal
  over what Ed25519, ES256 and ES384 keys signed (`HISTORY_SEAL_*`, see
  "History seal"), and the agent signatures
  (`CHAIN_AGENT_SIGNATURE_INVALID`) under the cert keys the dump signs or
  `--agent-keys` supplies.
- **Key statements**: walked from the `--trust-anchor` pins in write order;
  see "Anchoring keys".
- **Vault checkpoints**: the anchor row matches the live entry at its position
  and its signature verifies under an anchored key. One a classical key signed
  sits at or below the position the history seal covering that key names. A
  checkpoint without a matching `audit_vault` row is evidence that chain
  entries were removed out of band (`CHECKPOINT_ROW_MISSING`). The claim signed
  inside the envelope must say what the row says (position, tip hash, record
  subject, key id), or it is `CHECKPOINT_CLAIM_MISMATCH`: the hash cross-check
  reads the columns, so a rewritten column pair beside an intact envelope would
  otherwise pass. The report's `checkpointed` line
  (`vault.checkpointedChainCount`) says how many chains were compared with a
  checkpoint; the length of each of the others is the dump's own until its
  first checkpoint is written: rows removed from the end of such a chain leave
  nothing to compare with, so the dump passes. A fresh install writes its first
  checkpoints on the Server's periodic sweep.
- **A record export's length**: the export states the position of the record's
  latest checkpoint (`exportMetadata.expectedEntries`) and how many entries the
  Server wrote (`exportMetadata.totalEntries`). An export carrying fewer than
  the first is `CHECKPOINT_ROW_MISSING` and fewer than the second is
  `CHAIN_POSITION_GAP`; the report's `entry count` line says which count the
  chain was held to. Both counts are unsigned, as are the coverage fields of
  `checkpointEvidence`, so an export cut from the end with all of them
  deleted still passes on its own. `--expected-entry-count <n>`
  (`expectedEntryCount` in the library) holds it to a count you took out of
  band, such as the record's entry count read from the Server or an earlier
  export, and a different number of entries fails `CHAIN_POSITION_GAP`.
  An export from Server 4.0.0 or later embeds the record's latest checkpoint
  (`exportMetadata.checkpointEvidence`), signed: it is held to the
  chain the way a dump's checkpoints are, so a cut below it fails
  `CHECKPOINT_ROW_MISSING` whatever the counts say. Receipts on an export
  taken with `?receipts=true` are verified too (`RECEIPT_INVALID`). The
  checkpoint is placed in its key's window by the `iat` it signs. The block's
  coverage fields (`lastEntryPosition`, `coverage`, `coveredThroughPosition`,
  `uncoveredFromPosition`, `uncoveredEntries`) are held to the entries
  (`CHECKPOINT_COVERAGE_MISMATCH`, or `CHAIN_POSITION_GAP` for a last position
  above the last entry carried).
- **The anchor bucket**, with `--anchor-doc`: see "The anchor bucket".
- **Compliance attestations**: a signed `contentHash` or `attestedAt` in
  another form than the Server writes is `CONTENT_BINDING_MALFORMED`; with
  `--compliance-record`, each body is held to its entry (see "The anchor
  bucket").
- **The issuer**: every entry is signed under the issuer (CWT `iss`) its
  Server ran under, and the issuer moves only through an
  `ISSUER_CHANGE_ANNOUNCED` and `ISSUER_CHANGED` pair on the platform-ops
  chain. An issuer that neither began that chain nor is reached by such a pair,
  or an entry under a successor written before its announcement, is
  `CHAIN_ISSUER_CHANGE_UNEXPLAINED`. A dump scoped to one org holds no
  platform-ops chain, so the issuer is not checked there.
- **`org_admin_reads` chain**: leaf_hash is the RFC 9162 leaf hash of the
  envelope, sha256(0x00 || cose_sign1); leaf_index is gap-free per org; each
  leaf's signed claim gives its position, the previous leaf's hash, the
  record read, the reader's key, the filter and context of the read and its
  export batch, as its row does, and the org of the row is the owner the leaf
  signs for any reader but an agent, whose signed owner is the agent
  (`TENANT_READ_CLAIM_MISMATCH`); each leaf's
  signature verifies under the anchored key its envelope names
  (`TENANT_READ_SIGNATURE_INVALID`); and the person a row names in
  `actor_oidc_iss` / `actor_oidc_sub` is the one its leaf signs as
  `predicate.on_behalf_of.oidc` (`TENANT_READ_OIDC_MISMATCH`).
- **STH (signed tree head) checkpoints**: the RFC 9162 root over the first
  `tree_size` leaves matches the `root_hash` column, the signed claim gives the
  same size, root and key id, and names the row's `org_id` and `log_id` as the
  log it is of (`TENANT_CHECKPOINT_CLAIM_MISMATCH`), and the
  signature verifies. An
  inclusion proof from `GET /v1/audit/org-reads/checkpoints/{id}/proof` checks
  with the re-exported `verifyOrgReadInclusion`.
- **Unsigned rows**, graded as the Server grades them. The install began
  signing at the earliest `activated_at` in `vault_signing_keys`, retired keys
  included. From then on every writer holds a registered key, so an unsigned
  row written at or after that instant is a break: `CHAIN_ENTRY_UNSIGNED` for a
  chain entry, `CHECKPOINT_UNSIGNED` for a vault checkpoint,
  `TENANT_READ_LEAF_UNSIGNED` for a read-log leaf (its envelope kid is the
  unsigned sentinel `0000000000000000`) and `TENANT_CHECKPOINT_UNSIGNED` for a
  tree head. An unsigned entry or leaf after a signed one in the same chain or
  org log is a break whatever its time. Unsigned rows from before the first key
  activation stay reduced coverage, so an install that never registered a key
  still verifies.
- **Server fork detection**: two checkpoints at the same `tree_size` carrying
  different `root_hash` is `TENANT_CHECKPOINT_FORK`.
- **Key windows on checkpoints and the read log**: a vault checkpoint, a
  read-log leaf and a tree head whose signature verifies is held to the window
  of its key by the time its row was written (`created_at`, `read_at`,
  `checkpoint_at`), by the rule entries are held to. One written before the
  key's activation is `CHECKPOINT_KEY_NOT_YET_ACTIVE`,
  `TENANT_READ_KEY_NOT_YET_ACTIVE` or `TENANT_CHECKPOINT_KEY_NOT_YET_ACTIVE`;
  one written after its retirement is `CHECKPOINT_KEY_EXPIRED`,
  `TENANT_READ_KEY_EXPIRED` or `TENANT_CHECKPOINT_KEY_EXPIRED`. A row written
  exactly at the retirement passes, and a signature that does not verify is
  reported ahead of the window. With `--trust-anchor` the window is the one
  the key's statements sign; without, the one its registry row lists.

## Fail-closed posture

- An **empty or truncated vault** (zero entries) does NOT verify clean. It
  reports `CHAIN_EMPTY`.
- A vault row with no `cose_sign1` carries no signed envelope (every row in
  export format 2.0 has one, so the row came from a Server that wrote no
  envelope or had the column removed). It fails `UNSUPPORTED_FORMAT` rather than
  being parsed best-effort.

## Witness cosignatures

In a dump, witness cosignatures are kept verbatim and reported with their
checkpoint id and witness key id. The customer chooses the witness key and its
algorithm out of band. Give a tree head from the API with `--cosign-key` to
verify its co-signature (see "The org-read log").

## Wire format

See
[`src/types.ts`](https://github.com/agledger-ai/verify/blob/main/src/types.ts)
in the source repository. One JSON object per line:

| File | Description |
|---|---|
| `audit_vault.ndjson` | Per-record (and per-org schema-event) hash-chain entries. |
| `vault_checkpoints.ndjson` | Periodic signed checkpoints over the chain. |
| `vault_signing_keys.ndjson` | Public-key registry with rotation windows. |
| `vault_key_statements.ndjson` | Signed key statements (genesis, succession, closure) with their write time. |
| `org_admin_reads.ndjson` | Admin cross-party read log. |
| `org_admin_reads_checkpoints.ndjson` | Signed-tree-head envelopes over the read log. |
| `vault_batch_heads.ndjson` | Signed batch heads. Only from a Server that signs entries in batches; read when present. |
| `vault_batch_leaves.ndjson` | One leaf per batched entry, with its inclusion path to a head. Read when present. |
| `vault_history_seals.ndjson` | History seals an ML-DSA key signed at the retirement of a classical key. Read when present; see "History seal". |
| `vault_history_seal_leaves.ndjson` | One leaf per chain per seal, with its inclusion path to the seal's root. Read when present. |

An entry signed in a batch carries a marker in its signed header and no
signature of its own. It is verified through its leaf (the chain, the
position and the entry hash, proved into the head's Merkle root) and the head,
which is held to its key like an entry. A leaf that does not reach the signed
root is `BATCH_LEAF_MISMATCH`, a head that does not hold is
`BATCH_HEAD_INVALID`, and a marked entry with no leaf is `BATCH_UNATTESTED`,
so a dump with the two files removed fails. The one exception is an entry
written within 300 seconds before the newest head in the dump: the Server has
not covered it yet, the report counts it as not yet covered, and it is not
counted as verified. Take the dump again to get its leaf.

All timestamps are ISO-8601. Bigints are serialized as JS numbers.

## Conformance corpus

The DUMP-kind vectors under
[`testdata/conformance/dump/`](https://github.com/agledger-ai/verify/tree/main/testdata/conformance/dump)
(manifest:
[`manifest-dump.json`](https://github.com/agledger-ai/verify/blob/main/testdata/conformance/manifest-dump.json))
and the EXPORT-kind vectors under
[`testdata/conformance/export/`](https://github.com/agledger-ai/verify/tree/main/testdata/conformance/export)
(manifest:
[`manifest-export.json`](https://github.com/agledger-ai/verify/blob/main/testdata/conformance/manifest-export.json))
are the anti-drift seam shared with the independent Python verifier. They live
in the source repository; the npm package does not ship them. They are **real
Server output**, not synthesized here, so the two verifiers are held to the
same wire format and agree on every vector of the shared conformance corpus.

## License

Proprietary. See [LICENSE](./LICENSE). © AGLedger LLC. All rights reserved.

AGLedger is a trademark of AGLedger LLC. All other trademarks are the property of their respective owners. Patent pending.
