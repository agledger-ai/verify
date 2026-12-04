# Stale-pin export

`export.json` is an `/audit-export` from a Server that moved from Ed25519 to
ML-DSA. Its three entries are signed by an Ed25519 vault key, which handed over
to an ML-DSA-65 key; the ML-DSA key then retired the Ed25519 key with a closure
and a history seal. `exportMetadata.anchoredFrom` names the ML-DSA key.

| Pin | Key |
|---|---|
| `sha256:394997957ddc73c9033bfce621529ae39497ee1759abc7a9ecf72557d9ed8226` | the Ed25519 key, a pin held since before the upgrade |
| `sha256:4b108c8c25b73d7dcb0c1ac03210f74c61add45be1398ee6323dec1f5b025727` | the ML-DSA key, the current pin |

It was generated once with the `sealed()` builder in
`@agledger/verify-core`'s `src/__tests__/history-seal.test.ts` (run under that
repo's vitest, the export written with `JSON.stringify(exp, null, 2)`), then
`anchoredFrom` set to the ML-DSA pin. The keys were generated for it and their
private halves discarded, so a regeneration produces other pins: update the
table and the tests that name them.
