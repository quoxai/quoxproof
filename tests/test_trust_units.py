"""Unit edges for the TRUST-LAYER P1 modules that the shared vectors do not
reach (mirrors ward-sdk test/trust.test.ts): COSE sign/verify round trip with
a fresh key, strict CBOR decoding, JCS producer defaults and Python int
handling, and the legacy profile stubs. The vectors themselves are asserted
in tests/test_trust_vectors.py.
"""

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from quoxproof.cose import CborError, CborTag, cbor_decode, cbor_encode, sign_cose_sign1, verify_cose_sign1
from quoxproof.jcs import JcsError, jcs_canonicalize
from quoxproof.keyset import encode_base64url, key_id_from_raw_public_key, keyset_signed_bytes, parse_utc_time
from quoxproof.profiles import ProfileNotImplementedError, canonicalize_for_profile
from quoxproof.verify_artifact import TrustContext, _raw_public_key, sign_json_envelope, verify_json_envelope


def fresh_keyset():
    root, art = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    root_raw, art_raw = _raw_public_key(root), _raw_public_key(art)
    art_id = key_id_from_raw_public_key(art_raw)
    body = {
        "type": "quox-keyset",
        "version": 1,
        "issuer": "quox:org/unit",
        "seq": 1,
        "issued_at": "2026-11-21T00:00:00Z",
        "keys": [
            {
                "key_id": art_id,
                "alg": "Ed25519",
                "public_key": encode_base64url(art_raw),
                "purposes": ["report"],
                "not_before": "2026-01-01T00:00:00Z",
                "not_after": None,
                "status": "active",
                "revoked_at": None,
                "revocation_reason": None,
            }
        ],
    }
    root_id = key_id_from_raw_public_key(root_raw)
    sig = encode_base64url(root.sign(keyset_signed_bytes(body)))
    ctx = TrustContext(
        keyset={**body, "set_signatures": [{"key_id": root_id, "alg": "Ed25519", "sig": sig}]},
        pinned_roots=[{"key_id": root_id, "alg": "Ed25519", "public_key": encode_base64url(root_raw)}],
    )
    return art, art_id, ctx


T = "2026-11-21T00:00:00Z"


def test_fresh_key_signs_and_verifies_valid_in_both_envelopes():
    art, art_id, ctx = fresh_keyset()
    message = {"hello": "world", "n": 1.5}
    cose = sign_cose_sign1(message, key_id=art_id, private_key=art, content_type="application/vnd.quox.test+json")
    assert verify_cose_sign1(cose, ctx, purpose="report", claimed_time=T).result == "VALID"
    env = sign_json_envelope(message, key_id=art_id, private_key=art)
    assert verify_json_envelope(env, ctx, purpose="report", claimed_time=T).result == "VALID"


def test_refuses_to_sign_under_a_foreign_key_id():
    art, _, _ = fresh_keyset()
    with pytest.raises(ValueError):
        sign_cose_sign1({}, key_id="0000000000000000", private_key=art, content_type="x")


def test_garbage_and_flipped_signature():
    art, art_id, ctx = fresh_keyset()
    assert verify_cose_sign1(bytes.fromhex("ff"), ctx, purpose="report", claimed_time=T).result == "COSE_MALFORMED"
    cose = bytearray(sign_cose_sign1({"a": 1}, key_id=art_id, private_key=art, content_type="x"))
    cose[-1] ^= 1
    assert verify_cose_sign1(bytes(cose), ctx, purpose="report", claimed_time=T).result == "SIGNATURE_INVALID"


def test_json_envelope_without_message_is_canon_mismatch():
    art, art_id, ctx = fresh_keyset()
    env = sign_json_envelope({"a": 1}, key_id=art_id, private_key=art)
    del env["message"]
    assert verify_json_envelope(env, ctx, purpose="report", claimed_time=T).result == "CANON_MISMATCH"


def test_cbor_round_trips_deterministically():
    v = CborTag(18, [bytes.fromhex("a1"), {}, -8, "x", None, True, False, 1_000_000])
    b = cbor_encode(v)
    assert cbor_encode(cbor_decode(b)) == b


def test_cbor_sorts_map_keys_by_encoded_bytes():
    assert cbor_encode({"canon": 1, 4: 2, 1: 3}).hex() == "a301030402" + "6563616e6f6e01"


@pytest.mark.parametrize("hexs", ["0000", "9fff", "a201000101", "f93c00"])
def test_cbor_rejects_trailing_indefinite_duplicate_float(hexs):
    with pytest.raises(CborError):
        cbor_decode(bytes.fromhex(hexs))


def test_jcs_producer_rules_on_by_default_off_on_request():
    with pytest.raises(JcsError) as ei:
        jcs_canonicalize({"s": "e\u0301"})
    assert ei.value.code == "NON_NFC"
    assert jcs_canonicalize({"s": "e\u0301"}, producer_rules=False) == '{"s":"e\u0301"}'


def test_jcs_python_ints_follow_the_double_model():
    assert jcs_canonicalize([1, -1, 2**60, 10**21]) == "[1,-1,1152921504606847000,1e+21]"  # String(2**60) in JS
    with pytest.raises(JcsError):
        jcs_canonicalize(2**53 + 1)  # not exactly representable: refused, never rounded
    with pytest.raises(JcsError):
        jcs_canonicalize({1: "x"})


def test_jcs_combines_surrogate_pairs_held_as_two_code_points():
    # A str can hold a pair as two surrogate code points; JS sees one character.
    pair = chr(0xD83D) + chr(0xDE00)
    assert jcs_canonicalize(pair) == '"\U0001f600"'
    with pytest.raises(JcsError) as ei:
        jcs_canonicalize({"\U0001f600": 1, pair: 2})
    assert ei.value.code == "DUPLICATE_KEY"


def test_parse_utc_time_strict_profile():
    # Draft Addendum 2 rule 1: strict RFC 3339 UTC, epoch nanoseconds, full precision.
    assert parse_utc_time("1970-01-01T00:00:00Z") == 0
    assert parse_utc_time("2026-01-01T00:00:00.9999Z") == 1767225600999900000
    assert parse_utc_time("2026-01-01T00:00:00.000000001Z") == 1767225600000000001
    assert parse_utc_time("2024-02-29T00:00:00Z") == 1709164800000000000  # leap year
    assert parse_utc_time("2000-02-29T00:00:00Z") is not None  # divisible by 400
    for bad in (
        "2026-13-01T00:00:00Z",
        "2026-01-01T24:00:01Z",
        "2026-01-01T23:59:60Z",
        "2026-01-32T00:00:00Z",
        "2026-02-30T00:00:00Z",  # no rollover
        "2026-02-29T00:00:00Z",  # 2026 is not a leap year
        "1900-02-29T00:00:00Z",  # divisible by 100, not 400
        "2026-01-01T24:00:00Z",  # no hour 24
        "2026-01-01T00:00:00.0000000001Z",  # at most 9 fraction digits
        "2026-01-01T00:00:00+00:00",
        "2026-01-01T00:00:00z",
        "2026-01-01t00:00:00Z",
        "2026-01-01T00:00Z",
        "\u0662026-01-01T00:00:00Z",  # non-ASCII digit
        "x",
        None,
    ):
        assert parse_utc_time(bad) is None, bad


def test_profile_dispatch_and_stubs():
    assert canonicalize_for_profile("ward-canon-1", {"b": 1, "a": 2}) == '{"a":2,"b":1}'
    for p in ("quox-sortkeys-v1", "ward-pipe-v0.1", "nope"):
        with pytest.raises(ProfileNotImplementedError):
            canonicalize_for_profile(p, {})
