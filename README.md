# Domain TXT Proof Registry

A standalone GenLayer Intelligent Contract that records a domain-control proof only when **two independent DNS resolvers** agree on the same normalized TXT record set. It turns a mutable DNS TXT record into an auditable, consensus-backed proof that can be reused by on-chain identity, allowlists, and configuration systems.

## Why this exists

Checking a DNS record from one resolver trusts that resolver. This contract asks two operators — Google DNS and AdGuard DNS — to resolve the same domain, normalizes their different response formats, and requires agreement before a proof becomes active. A record visible to only one resolver is recorded as a negative verdict instead of being trusted. A broken or malformed source produces no receipt at all.

## GenLayer consensus

At deployment the owner fixes a canonical lowercase domain and an exact TXT token. `refresh()` makes the leader query both resolvers' public JSON APIs. Each response is bounded, parsed with duplicate-key rejection, and normalized:

- only `NOERROR` responses with a bounded answer section are accepted;
- TXT data is unwrapped from the quote style each resolver uses (Google returns bare strings, AdGuard returns quoted strings);
- TTL, record order, JSON key order, and extra fields are discarded;
- the canonical verdict keeps the sorted TXT record set per source, whether the token is present, and how many times it occurs.

Validators independently query both resolvers and recompute the complete verdict. Equivalence accepts quote-style, ordering, TTL and extra-field differences but rejects a changed record set, presence flag, count, token, domain, reason, or admission flag. If the two resolvers disagree about the token, that is an auditable `sources_disagree` verdict; if neither has it, the reason is `token_absent`. Both cases are recorded without activating a proof.

## State and calls

| Call | Result |
| --- | --- |
| `policy()` | Immutable owner, domain and expected TXT token |
| `refresh()` | Owner-only; observes both resolvers and records a complete verdict |
| `current()` | Latest admitted receipt, or empty string |
| `proof(number)` | An exact historic receipt, or empty string |

Eligibility is separate from activation. Unavailable, non-200, oversized, duplicate-key, `SERVFAIL`, or malformed answers revert atomically with no receipt. Audit numbers advance on every successful observation, including agreed negative verdicts.

## Verdict shape

```json
{
  "domain": "example.com",
  "token": "v=spf1 -all",
  "sources": {
    "google": {"present": true, "count": 1, "records": ["_k2n1...", "v=spf1 -all"]},
    "adguard": {"present": true, "count": 1, "records": ["_k2n1...", "v=spf1 -all"]}
  },
  "admitted": true,
  "reason": ""
}
```

## Scope and bounds

This is a two-source TXT agreement primitive, **not** DNSSEC validation, a domain-ownership guarantee, or a general DNS resolver. It accepts canonical lowercase domains up to 253 chars and a token of at most 200 printable characters without embedded quotes. Responses are capped at 256 KB and 100 answers. Source failure is a rollback, not a negative verdict. The two resolvers are public JSON endpoints operated independently, but neither is a cryptographic authority.

Empty or omitted constructor arguments select the documented example policy (`example.com`, `v=spf1 -all`), so a bare Studio deploy works. Explicit arguments are strictly validated.

## Reproduce (no wallet required)

```
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:GENVM_VERSION="v0.6.0-rc19"; .\.venv\Scripts\python.exe -m pytest -q
$env:GENVM_VERSION="v0.6.0-rc19"; .\.venv\Scripts\python.exe scripts/replay_dns.py
```

On macOS/Linux use `python3.12 -m venv .venv`, `source .venv/bin/activate` and normal shell exports.

The replay fetches both real resolver responses over HTTPS and feeds them through the same Direct Mode contract and captured validators. The first proof for `v=spf1 -all` is admitted; a second deployment looking for a nonexistent token records `token_absent` without activating anything. Output goes to `evidence/replay_output.json`.

## Layout

- `contracts/domain_txt_proof.py` — the Intelligent Contract
- `tests/test_gate.py` — Direct Mode suite (state, failures, validator equivalence, defaults)
- `scripts/replay_dns.py` — live two-resolver replay with no wallet
- `evidence/` — local verification and replay output
- `verification.json` — machine-readable verification record
- `DEPLOY.md` — Studio constructor arguments

[Google DNS JSON API](https://developers.google.com/speed/public-dns/docs/dns-over-https) · [AdGuard DNS JSON API](https://adguard-dns.io/kb/general/dns-providers/) · [GenLayer Direct Mode](https://docs.genlayer.com/api-references/genlayer-test/direct)
