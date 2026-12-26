"""The L2 "witnessed" rung: a WARD chain kept by someone else holds this checkpoint.

A witness file is ``{"chain_id", "entries", "tips"}``: WARD entries in seq order
(a whole chain, or a window of one) and the signed tips over them. It counts only
when all of this holds, and every answer names the first point that failed:

- the checkpoint matches the receipts, and its signature is valid;
- the caller supplied the witness's public key. A key inside the file is never used,
  because whoever made the file could have put it there;
- that key did not sign the receipts or the checkpoint: a chain you sign yourself is
  an anchor (see tip.py), not a witness;
- every entry belongs to the chain the file names, the WARD chain verifies, and every
  tip in it is signed by that key;
- an entry holds the checkpoint's hash and id, and a signed tip at or after that entry
  covers it. A tip outside the supplied entries is not checked, so it covers nothing;
- that entry can be read in only one way. A ward_version 0.1 hash joins the fields with
  "|", so an entry with "|" inside a field could be cut to show another date or id.

What it proves: the holder of the witness key recorded this chain head, by its own
clock. Not that the tool calls were right, or that they ran in a governed plane.
"""

from __future__ import annotations

import base64
from typing import Any, Mapping, Optional, Sequence

from .chain import WARD_LEGACY_VERSION, verify_ward_chain
from .crypto import public_key_from_raw_b64, raw_public_key_b64
from .wardcanon import MAX_SAFE_INTEGER


def _same_key_form(b64: Any) -> Optional[str]:
    """One spelling per key, so two encodings of the same key compare equal."""
    key = public_key_from_raw_b64(b64) if isinstance(b64, str) else None
    return raw_public_key_b64(key) if key else None


def _embedded_key(signed: Any) -> Any:
    sig = signed.get("sig") if isinstance(signed, Mapping) else None
    return sig.get("public_key") if isinstance(sig, Mapping) else None


def _is_seq(v: Any) -> bool:
    return type(v) is int and 1 <= v <= MAX_SAFE_INTEGER


def verify_witness(
    witness: Any,
    tip: Optional[Mapping[str, Any]],
    checkpoint: Mapping[str, Any],
    receipts: Sequence[Mapping[str, Any]],
    witness_public_key_b64: Optional[str] = None,
    pinned_public_key_b64: Optional[str] = None,
) -> dict:
    """-> {available, verified, reason} or, when it holds, who recorded it, where and when. Never raises.

    ``checkpoint`` is the verify_tip result for ``tip`` over ``receipts``.
    """

    def no(reason: str) -> dict:
        return {"available": True, "verified": False, "reason": reason}

    if tip is None:
        return no("no_checkpoint")
    if checkpoint.get("matches") is not True or checkpoint.get("sig_valid") is not True:
        return no("checkpoint_does_not_match_receipts")
    if not witness_public_key_b64:
        return no("no_witness_key")
    witness_key = _same_key_form(witness_public_key_b64)
    if witness_key is None:
        return no("witness_key_invalid")
    signers = [_embedded_key(x) for x in (*receipts, tip)] + [pinned_public_key_b64]
    if witness_key in {_same_key_form(k) for k in signers}:
        return no("witness_key_signed_the_receipts")

    w = witness if isinstance(witness, Mapping) else {}
    chain_id, entries, tips = w.get("chain_id"), w.get("entries"), w.get("tips")
    if not isinstance(chain_id, str) or not all(
        isinstance(rows, list) and rows and all(isinstance(r, Mapping) for r in rows) for rows in (entries, tips)
    ):
        return no("witness_file_malformed")
    if not all(_is_seq(e.get("seq")) for e in entries) or not all(_is_seq(t.get("tip_seq")) for t in tips):
        return no("witness_file_malformed")
    if any(e.get("chain_id") != chain_id for e in entries):
        return no("witness_chain_id_mismatch")

    result = verify_ward_chain(
        chain_id, entries, tips=tips, public_key=base64.b64decode(witness_key), require_signatures=True
    )
    whole = result["status"] == "INTACT"
    if not whole and (result["status"], result.get("reason")) != ("PARTIAL", "WINDOWED"):
        return no(f"witness_chain_{result.get('reason') or result['status']}")

    entry = next(
        (e for e in entries if e.get("payload_hash") == tip.get("tip_chain_hash") and e.get("source_id") == tip.get("tip_id")),
        None,
    )
    if entry is None:
        return no("checkpoint_not_in_witness_chain")
    if entry["ward_version"] == WARD_LEGACY_VERSION and any("|" in v for v in entry.values() if isinstance(v, str)):
        return no("witness_entry_ambiguous")
    seqs = {e["seq"] for e in entries}
    if not any(t["tip_seq"] in seqs and t["tip_seq"] >= entry["seq"] for t in tips):
        return no("entry_not_covered_by_a_signed_tip")
    return {
        "available": True,
        "verified": True,
        "chain_id": chain_id,
        "seq": entry["seq"],
        "ward_entry_id": entry.get("ward_entry_id"),
        "witnessed_at": entry.get("witnessed_at"),
        "from_genesis": whole,
    }
