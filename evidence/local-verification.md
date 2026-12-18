# Local verification — Domain TXT Proof Registry

Date: 18 December 2026. No wallet was used; all checks ran locally in GenLayer Direct Mode.

## Environment

- Python 3.12.10, `genlayer-test==0.30.2`, `genlayer-py==0.19.2`, `cloudpickle==3.1.3`
- `GENVM_VERSION=v0.6.0-rc19`
- Contract source SHA-256: `d6fa17e76d449d2ab1ee79246263f80e1c083571998b349f79894b942ee9e0d1`

## Tests

`python -m pytest -q` → **24 passed, 0 failed**.

Coverage includes:

- admission when both resolvers report the token, with active receipt and validator agreement;
- auditable negative verdicts `sources_disagree` and `token_absent` with no activation;
- normalization of quote style, record order, TTL and extra fields in validator equivalence;
- rejection of changed admission flag, reason, token, domain, presence, count, record set and tampered live records;
- upstream failures that revert atomically: non-200, invalid JSON, duplicate JSON keys, SERVFAIL, oversized bodies, oversized answer sets, malformed TXT quoting, missing answer section, invalid answer types;
- owner-only refresh and monotone numbered receipts;
- bare, empty and omitted constructor arguments resolving to the documented defaults;
- custom domain/token deployment and immutable policy.

The contract was loaded and executed by GenVM v0.6.0-rc19 during every test; no AST-level restriction was encountered.

## Live replay

`python scripts/replay_dns.py` fetched both real resolver responses over HTTPS and replayed them through the same contract and captured validators. Both validators agreed on both runs.

1. Proof for `example.com` / `v=spf1 -all`: `admitted: true`, `reason: ""`; Google and AdGuard returned the same two normalized TXT records even though one quotes values and the other does not.
2. Second deployment looking for `gl-nonexistent-proof-token`: `admitted: false`, `reason: "token_absent"`, count 0 in both sources, no active proof.

Full output: `evidence/replay_output.json`; machine-readable summary: `verification.json`.

## Studio Dev status

This build has **not** been deployed to Studio Dev because no wallet was available during verification. On-chain transaction hashes should be appended here after deployment under Full Consensus. A deployment guide with exact constructor arguments is in `DEPLOY.md`.
