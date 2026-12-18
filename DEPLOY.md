# Studio deployment — constructor arguments

`__init__(domain: str, token: str)`

| Position | Field | Example | Rule |
| --- | --- | --- | --- |
| 0 | `domain` | `"example.com"` | canonical lowercase domain, max 253 chars |
| 1 | `token` | `"v=spf1 -all"` | 1–200 printable chars, no embedded quotes |

Empty or omitted arguments select the documented defaults (`example.com`, `v=spf1 -all`), so a bare Studio deploy works. The constructor defaults were added deliberately so deployment does not fail on an empty input form.

Explicit deployment input:

```json
{"args":["example.com","v=spf1 -all"]}
```

If the dialog asks for raw calldata, paste this base64 value (verified by decoding it back to the arguments above):

```
DgRhcmdzFVxleGFtcGxlLmNvbVx2PXNwZjEgLWFsbA==
```

Keep `fee_value`, `salt_nonce`, `user_value` and `valid_until` as they are; only replace the constructor payload. After the transaction finalizes, check **GenVM Result: SUCCESS** — `FINALIZED` plus `Consensus Result: Accepted` can still mean the validators agreed on an execution error.

## After deployment

1. Call view `policy()` and confirm `domain`, `token` and the owner address.
2. Call write `refresh()` from the owner wallet. For the default policy, expect `admitted: true`, `reason: ""`, and both sources reporting `present: true`.
3. Deploy a second instance with token `"gl-nonexistent-proof-token"` and call `refresh()` — expect `admitted: false`, `reason: "token_absent"`, and `current()` still empty.
4. Send the deployment and refresh transaction hashes back so they can be recorded in `evidence/`.
