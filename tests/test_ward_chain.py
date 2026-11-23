"""WARD chain walker: tips resolved through a key set (TRUST-LAYER P1 rule engine).

The shared chain vectors (tests/test_trust_vectors.py) pin tips verified with a
deployment-resolved public key, the ward-sdk behaviour. This file pins the key
set path the Go verifier also has: the tip's key_id resolved through
quoxproof.keyset and decided by verify_artifact with purpose "ward-tip", the
tip_chain_hash text as signed bytes and created_at as the claimed time. Inputs
come from the synced fixtures only (TEST keys).
"""

from __future__ import annotations

import base64
import copy
import json
import os

DIR = os.path.join(os.path.dirname(__file__), "fixtures", "trust")


def load(rel: str):
    with open(os.path.join(DIR, rel), encoding="utf-8") as fh:
        return json.load(fh)


def _case(name):
    return next(v for v in load("chain/cases.json")["vectors"] if v["name"] == name)


def _ctx():
    from quoxproof.verify_artifact import TrustContext

    f = load("keyset/keyset-valid.json")
    return TrustContext(keyset=f["keyset"], pinned_roots=f["pinned_roots"])


def _key(name):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    k = next(k for k in load("keyset/test-keys.json")["keys"] if k["name"] == name)
    return k, Ed25519PrivateKey.from_private_bytes(bytes.fromhex(k["seed_hex"]))


def _verify(inp, **kw):
    from quoxproof.chain import verify_ward_chain

    return verify_ward_chain(inp["chain_id"], inp["entries"], tips=inp["tips"], **kw)


def test_tips_signed_by_active_key_verify_through_key_set():
    inp = _case("tip_signed_intact")["input"]
    r = _verify(inp, keyset=_ctx())
    assert r["status"] == "INTACT"
    assert (r["tips_verified"], r["signatures_verified"], r["warnings"]) == (2, 2, [])


def test_tip_key_without_ward_tip_purpose_is_refused():
    inp = copy.deepcopy(_case("tip_signed_intact")["input"])
    k, priv = _key("facts2")
    tip = inp["tips"][0]
    tip["key_id"] = k["key_id"]
    tip["sig"] = base64.b64encode(priv.sign(tip["tip_chain_hash"].encode())).decode()
    r = _verify(inp, keyset=_ctx())
    assert (r["status"], r["reason"]) == ("BROKEN", "TIP_SIGNATURE_INVALID")
    assert r["details"]["key_result"] == "KEY_PURPOSE"
    assert r["details"]["key_id"] == k["key_id"]


def test_tip_bad_signature_through_key_set():
    inp = copy.deepcopy(_case("tip_signed_intact")["input"])
    _, other = _key("facts2")
    tip = inp["tips"][1]
    tip["sig"] = base64.b64encode(other.sign(tip["tip_chain_hash"].encode())).decode()
    r = _verify(inp, keyset=_ctx())
    assert (r["status"], r["reason"], r["details"]["key_result"]) == ("BROKEN", "TIP_SIGNATURE_INVALID", "SIGNATURE_INVALID")
    assert r["details"]["tip_id"] == tip["tip_id"]


def test_tip_sig_not_standard_base64_cannot_verify_through_key_set():
    inp = copy.deepcopy(_case("tip_signed_intact")["input"])
    tip = inp["tips"][0]
    tip["sig"] = tip["sig"].rstrip("=")  # unpadded: not strict standard base64
    r = _verify(inp, keyset=_ctx())
    assert (r["status"], r["details"]["key_result"]) == ("BROKEN", "SIGNATURE_INVALID")


def test_public_key_wins_over_key_set():
    # A deployment-resolved key is used when both are given (as in the Go verifier).
    _, other = _key("facts2")
    from cryptography.hazmat.primitives import serialization

    raw = other.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    inp = _case("tip_signed_intact")["input"]
    r = _verify(inp, keyset=_ctx(), public_key=raw, expected_key_id="53513dd352e4bd64")
    assert (r["status"], r["reason"]) == ("BROKEN", "TIP_SIGNATURE_INVALID")


def test_empty_chain_is_intact_at_genesis():
    from quoxproof.chain import verify_ward_chain, ward_genesis_hash

    r = verify_ward_chain("ward:org/acme/env/production", [])
    assert r["status"] == "INTACT" and r["head_chain_hash"] == ward_genesis_hash("ward:org/acme/env/production")
    assert (r["entry_count"], r["head_seq"], r["ward_version"]) == (0, 0, "0.2")
