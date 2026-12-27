# QuoxProof

![Quox project overview](docs/assets/readme-hero.png)

Offline-verifiable, Ed25519-signed receipts for every AI agent tool call.

```python
import quoxproof
quoxproof.enable()

@quoxproof.tool
def search(query: str) -> str:
    return f"results for {query}"

search("agentic AI")
```

Every call writes a signed, hash-chained receipt to `~/.quox/proofs/`. Verify it
later with no server, no account, no shared secret:

```
quoxproof verify ~/.quox/proofs/<session>.ndjson
```

## Why it is different

A backend audit service signs receipts with a secret shared with its own server,
so a receipt cannot be checked without that server and your API key. QuoxProof
signs with Ed25519 (asymmetric) and carries the public key in the receipt, so
anyone can verify it offline. The verifier reports the trust ladder honestly and
never collapses it to a single green tick: a receipt that proves "the SDK
recorded this call" is a weaker claim than "this action ran through a governed
plane", and QuoxProof says which one it can back.

## Checkpoints (anti-rewrite anchor)

Pin the head of a chain with a signed checkpoint, then detect any later
truncation or tail-rewrite:

```
quoxproof checkpoint ~/.quox/proofs/<session>.ndjson     # writes <session>.tip.json
quoxproof verify ~/.quox/proofs/<session>.ndjson --tip ~/.quox/proofs/<session>.tip.json
```

A checkpoint is a WARD tip by another name (Ed25519 over the head hash). It is an
anti-rewrite anchor, not third-party witnessing, and the verifier says so.

## Witnessed checkpoints (offline check)

If someone else records your checkpoint in a WARD chain they sign, the verifier can
check that record with no network:

```
quoxproof verify <session>.ndjson --tip <session>.tip.json \
  --witness <witness>.json --witness-key <the witness's public key, base64>
```

The witness file is `{"chain_id", "entries", "tips"}`: WARD entries in order and the
signed tips over them. Get the witness's key from the witness, not from the file: a
key inside the file is never used. The key that signed the receipts cannot also be
the witness. If the witness does not hold, the command says why and exits 1, even
when the receipts themselves are intact.

Every entry must name the chain the file names. WARD version 0.1 entries join their
fields with `|` before hashing, so a 0.1 entry with `|` inside any field is refused:
the same signed hash could be read with another date or id. Version 0.2 entries do
not have this problem.

A pass means the holder of that key recorded this chain head, at the time on their
own clock. It does not mean the tool calls were right, or that they ran in a
governed plane. The check is all that exists so far: no command here sends a
checkpoint to a witness or fetches a witness file.

## In-browser viewer

`viewer/receipt-viewer.html` is a single self-contained page: drop a receipt file
(and optionally a checkpoint) and it verifies the signatures and hash chain in your
browser via WebCrypto. No install, no upload, no backend.

Status: local signing, chaining, checkpoints, and offline verification are driven
end to end (Python + an in-browser verifier). LangChain and MCP auto-hooks are
driven against the real frameworks. The witnessed check is tested against made-up
WARD chains, not yet against a live witness. Sending checkpoints to QuoxCORE and
governed execution are not built.

## Canonical forms and WARD chains

- Receipt hashes (`receipt_hash`, `payload_hash`) use QuoxProof's own receipt
  canonical form (`quoxproof.canonical`). It is not the `ward-canon-1` profile:
  it serialises finite non-integers, which `ward-canon-1` refuses.
- `ward-canon-1` (`quoxproof.wardcanon`, and `canonicalize_for_profile("ward-canon-1")`)
  is the strict WARD SPEC 3.2 profile. `quoxproof.chain.verify_ward_chain` verifies
  WARD chains (v0.1 pipe hash and v0.2 canonical hash). Both pass the shared WARD
  trust vectors (`tests/fixtures/trust/`).
- NFC is decided with `unicodedata` when every code point is assigned in the local
  Unicode data (stable on every later version, UAX #15); a locally unassigned code point
  is refused as NFC_UNVERIFIABLE (`quoxproof.nfc`), so two machines agree or one refuses.
  An older Python knows fewer characters (3.9 and 3.10 ship Unicode 13, 3.11 ships 14,
  3.12 ships 15), so it refuses newer ones and names its Unicode version in the refusal.
  A chain that holds one is UNVERIFIABLE there, or BROKEN if another check fails.
