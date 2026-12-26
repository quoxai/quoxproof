"""A key set whose seq is too large for a double is refused, never an uncaught error."""

from __future__ import annotations

import json
import os

import pytest

PATH = os.path.join(os.path.dirname(__file__), "fixtures", "trust", "keyset", "keyset-valid.json")


@pytest.mark.parametrize("seq", [10**400, -(10**400), float("inf"), float("nan"), 2**53, 1.5, -1])
def test_key_set_seq_out_of_range_is_refused(seq):
    from quoxproof.verify_artifact import ArtifactSignature, TrustContext, verify_artifact

    with open(PATH, encoding="utf-8") as fh:
        f = json.load(fh)
    f["keyset"]["seq"] = seq
    sig = ArtifactSignature(
        alg="Ed25519",
        key_id="a" * 16,
        purpose="ward-tip",
        sig="AA",
        signed_bytes=b"x",
        claimed_time="2026-01-01T00:00:00.000Z",
    )
    r = verify_artifact(sig, TrustContext(keyset=f["keyset"], pinned_roots=f["pinned_roots"]))
    assert r.result == "KEYSET_INVALID"
