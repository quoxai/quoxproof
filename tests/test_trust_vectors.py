"""TRUST-LAYER P1 shared vectors (draft sections 1 to 5 and 7), Python verifier.

Every file under tests/fixtures/trust/ is a verbatim copy of the WARD spec
repo's vectors/trust/ (synced by scripts/sync_trust_vectors.py, hashes pinned
in MANIFEST.json). This suite loads EVERY vector file and asserts quoxproof
returns exactly the recorded result: the same bytes for canon/jcs, the same
result code, notes and warnings for keyset and envelope. A fixture file with
no handler fails the suite, so a new vector group can never be skipped
silently. This mirrors ward-sdk conformance/trust-vectors.test.ts.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct

import pytest

DIR = os.path.join(os.path.dirname(__file__), "fixtures", "trust")


def load(rel: str):
    with open(os.path.join(DIR, rel), encoding="utf-8") as fh:
        return json.load(fh)


MANIFEST = load("MANIFEST.json")
FILES = sorted(MANIFEST["files"])


# --- tagged input decoding (README "canon/jcs format") -----------------------
def untag(v):
    if isinstance(v, list):
        return [untag(e) for e in v]
    if isinstance(v, dict):
        if list(v) == ["$f64"]:
            return struct.unpack(">d", bytes.fromhex(v["$f64"]))[0]
        if list(v) == ["$utf16"]:
            units = v["$utf16"]
            return struct.pack(">%dH" % len(units), *units).decode("utf-16-be", "surrogatepass")
        if list(v) == ["$nest"]:
            # {"$nest": {depth, container: "array" | "object", leaf}}: leaf wrapped in depth containers
            x = untag(v["$nest"]["leaf"])
            for _ in range(v["$nest"]["depth"]):
                x = [x] if v["$nest"]["container"] == "array" else {"a": x}
            return x
        return {k: untag(e) for k, e in v.items()}
    return v


def run_jcs(vec, producer_rules: bool):
    from quoxproof.jcs import JcsError, jcs_canonicalize, parse_jcs_json

    try:
        value = parse_jcs_json(vec["input_json_text"]) if "input_json_text" in vec else untag(vec["input"])
        out = jcs_canonicalize(value, producer_rules=producer_rules)
        return {"output": out, "utf8_hex": out.encode("utf-8").hex()}
    except JcsError as e:
        return {"reject": e.code}


def _jcs_vectors():
    out = []
    for rel in FILES:
        if re.match(r"^canon/jcs/.+\.json$", rel):
            f = load(rel)
            assert f["profile"] == "jcs-rfc8785"
            for v in f["vectors"]:
                out.append(pytest.param(v, id=f"{f['group']}/{v['name']}"))
    return out


JCS_VECTORS = _jcs_vectors()


@pytest.mark.parametrize("vec", JCS_VECTORS)
def test_jcs_plain_rfc8785(vec):
    assert run_jcs(vec, False) == vec["jcs"]


@pytest.mark.parametrize("vec", JCS_VECTORS)
def test_jcs_producer_rules(vec):
    r = run_jcs(vec, True)
    if vec["producer"].get("accept"):
        assert r == vec["jcs"]
    else:
        assert r == {"reject": vec["producer"]["reject"]}


@pytest.mark.parametrize("vec", JCS_VECTORS)
def test_jcs_profile_dispatch_agrees(vec):
    from quoxproof.jcs import JcsError, parse_jcs_json
    from quoxproof.profiles import canonicalize_for_profile

    try:
        value = parse_jcs_json(vec["input_json_text"]) if "input_json_text" in vec else untag(vec["input"])
        got = {"output": canonicalize_for_profile("jcs-rfc8785", value)}
    except JcsError as e:
        got = {"reject": e.code}
    if vec["producer"].get("accept"):
        assert got == {"output": vec["jcs"]["output"]}
    else:
        assert got == {"reject": vec["producer"]["reject"]}


# --- legacy profiles ----------------------------------------------------------
def test_legacy_ward_pipe_v0_1_recorded_hashes_are_sha256_of_recorded_preimages():
    f = load("canon/legacy/ward-pipe-v0.1.json")
    sha = lambda s: hashlib.sha256(s.encode("utf-8")).hexdigest()  # noqa: E731
    for g in f["genesis"]:
        assert sha(g["preimage"]) == g["genesis_hash"], g["chain_id"]
    for p in f["payloads"]:
        assert sha(p["canonical"]) == p["payload_hash"], p["name"]
    for e in f["chain"]["entries"] + f["entries"]:
        assert sha(e["preimage"]) == e["chain_hash"], e["name"]


def test_legacy_ward_pipe_v0_1_dispatch_refuses():
    from quoxproof.profiles import ProfileNotImplementedError, canonicalize_for_profile

    with pytest.raises(ProfileNotImplementedError):
        canonicalize_for_profile("ward-pipe-v0.1", {})


def _pipe_fields(t, version, issuer):
    """A ward-pipe-v0.1 input tuple as WARD hash-body fields."""
    return {
        "ward_version": version,
        "ward_entry_id": t["wardEntryId"],
        "chain_id": t["chainId"],
        "seq": t["seq"],
        "witnessed_at": t["timestamp"],
        "source_kind": t["sourceKind"],
        "source_id": t["sourceId"],
        "payload_hash": t["payloadHash"],
        "prev_chain_hash": t["prevChainHash"],
        "issuer_id": issuer,
    }


def test_legacy_ward_pipe_v0_1_genesis_recomputed():
    from quoxproof.chain import ward_genesis_hash

    for g in load("canon/legacy/ward-pipe-v0.1.json")["genesis"]:
        assert ward_genesis_hash(g["chain_id"]) == g["genesis_hash"], g["chain_id"]


def test_legacy_ward_pipe_v0_1_payloads_agree_under_ward_canon_1():
    # The captured payloads hold only ASCII strings, nulls and objects, where
    # crypto.js canonicalize and ward-canon-1 agree byte for byte.
    from quoxproof.wardcanon import ward_canonicalize

    for p in load("canon/legacy/ward-pipe-v0.1.json")["payloads"]:
        assert ward_canonicalize(p["input"]) == p["canonical"], p["name"]


def test_legacy_ward_pipe_v0_1_chain_hash():
    from quoxproof.chain import ward_chain_hash_v0_1

    f = load("canon/legacy/ward-pipe-v0.1.json")
    entries = f["chain"]["entries"] + f["entries"]
    assert entries
    for e in entries:
        assert ward_chain_hash_v0_1(_pipe_fields(e["input"], "0.1", "")) == e["chain_hash"], e["name"]


def test_legacy_ward_pipe_v0_1_delimiter_injection_collides_and_v0_2_differs():
    from quoxproof.chain import ward_chain_hash_v0_1, ward_chain_hash_v0_2

    pairs = load("canon/legacy/ward-pipe-v0.1.json")["delimiter_injection"]
    assert len(pairs) == 2
    for d in pairs:
        v01, v02 = d["v0_1"], d["v0_2_ward_canon_1"]
        issuer = v02["extra_fields"]["issuer_id"]
        ha = ward_chain_hash_v0_1(_pipe_fields(d["tuple_a"], "0.1", ""))
        hb = ward_chain_hash_v0_1(_pipe_fields(d["tuple_b"], "0.1", ""))
        assert (ha, hb) == (v01["chain_hash_a"], v01["chain_hash_b"]) and ha == hb, d["name"]
        a2 = ward_chain_hash_v0_2(_pipe_fields(d["tuple_a"], "0.2", issuer))
        b2 = ward_chain_hash_v0_2(_pipe_fields(d["tuple_b"], "0.2", issuer))
        assert (a2, b2) == (v02["chain_hash_a"], v02["chain_hash_b"]) and a2 != b2, d["name"]


@pytest.mark.parametrize(
    "rel",
    [
        "canon/legacy/quox-sortkeys-v1.json",
        "canon/legacy/volt-canonical-src.json",
        "canon/legacy/volt-sdk-canonical.json",
    ],
)
def test_legacy_sortkeys_dispatch_is_a_stub_that_refuses(rel):
    from quoxproof.profiles import ProfileNotImplementedError, canonicalize_for_profile

    assert load(rel)["vectors"]
    with pytest.raises(ProfileNotImplementedError):
        canonicalize_for_profile("quox-sortkeys-v1", {})


@pytest.mark.skip(
    reason="quox-sortkeys-v1 byte-exact legacy vectors: the verify path is not implemented in "
    "quoxproof (frozen VOLT/report canonicaliser; lands with the dashboard work)"
)
def test_legacy_sortkeys_byte_exact():
    pass


def test_ward_canon_1_dispatches_to_existing_canonicaliser():
    from quoxproof.canonical import canonicalize
    from quoxproof.profiles import canonicalize_for_profile

    v = {"b": 1, "a": [2, "x"]}
    assert canonicalize_for_profile("ward-canon-1", v) == canonicalize(v) == '{"a":[2,"x"],"b":1}'


# --- ward-canon-1 (WARD SPEC 3.2) --------------------------------------------
WARD_CANON_FILE = load("canon/ward-canon-1/cases.json")
WARD_CANON_VECTORS = [pytest.param(v, id=f"{v['group']}/{v['name']}") for v in WARD_CANON_FILE["vectors"]]


def run_ward_canon(vec):
    from quoxproof.wardcanon import WardCanonError, ward_canonicalize, ward_parse

    try:
        value = ward_parse(vec["input_json_text"]) if "input_json_text" in vec else untag(vec["input"])
        out = ward_canonicalize(value)
        b = out.encode("utf-8")
        return {"output": out, "utf8_hex": b.hex(), "sha256": hashlib.sha256(b).hexdigest()}
    except WardCanonError as e:
        return {"reject": e.code}


def test_ward_canon_1_file_header():
    assert WARD_CANON_FILE["profile"] == "ward-canon-1"
    assert WARD_CANON_FILE["nfc_tables"]["nfc_safe_range"] == [0, 255]


def test_ward_canon_1_nfc_tables_agree_with_unicodedata():
    # Python decides NFC fully (unicodedata); the generator's tables, derived from
    # String.prototype.normalize, must agree with it on every pair they name.
    import unicodedata

    pairs = WARD_CANON_FILE["nfc_tables"]["latin1_nfd_pairs"]
    assert len(pairs) == 53
    for base, mark, composed in pairs:
        assert unicodedata.normalize("NFC", chr(base) + chr(mark)) == chr(composed)
        assert unicodedata.normalize("NFD", chr(composed)) == chr(base) + chr(mark)
    latin1 = "".join(chr(c) for c in range(0x100))
    assert unicodedata.normalize("NFC", latin1) == latin1


@pytest.mark.parametrize("vec", WARD_CANON_VECTORS)
def test_ward_canon_1_case(vec):
    # Every vector is decided here, including the outside_latin1 ones the Go
    # verifier refuses as NFC_UNVERIFIABLE: no skip, no permitted difference.
    assert run_ward_canon(vec) == vec["expect"]


# --- WARD chains (per-entry profile dispatch on ward_version) -----------------
CHAIN_FILE = load("chain/cases.json")
CHAIN_CASES = [pytest.param(v, id=v["name"]) for v in CHAIN_FILE["vectors"]]


def _without_message(r):
    r = dict(r)
    if isinstance(r.get("details"), dict):
        r["details"] = {k: v for k, v in r["details"].items() if k != "message"}
    return json.dumps(r, sort_keys=True)


def run_chain_case(v):
    import base64

    from cryptography.hazmat.primitives import serialization

    from quoxproof.chain import verify_ward_chain

    inp = v["input"]
    pub = None
    if inp["public_key_pem"] is not None:
        k = serialization.load_pem_public_key(inp["public_key_pem"].encode("ascii"))
        pub = k.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        assert base64.urlsafe_b64encode(pub).rstrip(b"=").decode() == inp["public_key"]
    return verify_ward_chain(
        inp["chain_id"],
        inp["entries"],
        tips=inp["tips"],
        public_key=pub,
        expected_key_id=inp["expected_key_id"],
        require_signatures=inp["require_signatures"],
    )


@pytest.mark.parametrize("vec", CHAIN_CASES)
def test_chain_case(vec):
    # Status, reason, every details member except the free-text message, and
    # (for INTACT) head, counts and warnings, exactly as the reference returned.
    assert _without_message(run_chain_case(vec)) == _without_message(vec["expected"])


def test_ward_canon_1_dispatch_is_the_strict_profile():
    # One profile name, one meaning: dispatch goes to quoxproof.wardcanon, which
    # refuses what the receipt canonicaliser (quoxproof.canonical) would serialise.
    from quoxproof.profiles import canonicalize_for_profile
    from quoxproof.wardcanon import WardCanonError

    with pytest.raises(WardCanonError) as ei:
        canonicalize_for_profile("ward-canon-1", {"a": 1.5})
    assert ei.value.code == "NON_INTEGER"
    with pytest.raises(WardCanonError) as ei:
        canonicalize_for_profile("ward-canon-1", {"\U00010000": 1, "\ue000": 2, "e\u0301": 3})
    assert ei.value.code == "NON_NFC"
    assert canonicalize_for_profile("ward-canon-1", {"\U00010000": 1, "\ue000": 2}) == '{"\ue000":2,"\U00010000":1}'


# --- keys and key set ---------------------------------------------------------
def _priv_from_seed(seed_hex: str):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))


def _raw_pub(priv) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def test_test_keys_are_marked_and_rederive_from_seeds():
    import base64

    from quoxproof.keyset import key_id_from_raw_public_key

    f = load("keyset/test-keys.json")
    assert "TEST KEYS ONLY" in f["warning"]
    for k in f["keys"]:
        raw = _raw_pub(_priv_from_seed(k["seed_hex"]))
        assert base64.urlsafe_b64encode(raw).rstrip(b"=").decode() == k["public_key"]
        assert key_id_from_raw_public_key(raw) == k["key_id"]


def test_keyset_valid_verifies_against_pinned_root():
    from quoxproof.keyset import verify_keyset

    f = load("keyset/keyset-valid.json")
    ks = verify_keyset(f["keyset"], pinned_roots=f["pinned_roots"])
    assert ks["seq"] == f["keyset"]["seq"]


def test_keyset_signed_bytes_are_jcs_of_set_minus_signatures():
    from quoxproof.jcs import jcs_canonicalize
    from quoxproof.keyset import keyset_signed_bytes

    f = load("keyset/keyset-valid.json")
    body = {k: v for k, v in f["keyset"].items() if k != "set_signatures"}
    assert jcs_canonicalize(body).encode("utf-8").hex() == f["signed_bytes_hex"]
    assert keyset_signed_bytes(f["keyset"]).hex() == f["signed_bytes_hex"]


def test_keyset_rollback_below_last_seen():
    from quoxproof.keyset import KeysetError, verify_keyset

    f = load("keyset/keyset-valid.json")
    with pytest.raises(KeysetError) as ei:
        verify_keyset(f["keyset"], pinned_roots=f["pinned_roots"], last_seen_seq=f["keyset"]["seq"] + 1)
    assert ei.value.code == "KEYSET_ROLLBACK"


def _ctx(inputs):
    from quoxproof.verify_artifact import TrustContext

    return TrustContext(
        keyset=inputs["keyset"],
        pinned_roots=inputs["pinned_roots"],
        last_seen_seq=inputs["last_seen_seq"],
        trusted_time_authorities=inputs["trusted_time_authorities"],
    )


def _summary(r):
    return {"result": r.result, "notes": r.notes, "warnings": r.warnings}


def _expected(v):
    return {"result": v["expected_result_code"], "notes": v["expected_notes"], "warnings": v["expected_warnings"]}


def run_keyset_case(v):
    from quoxproof.verify_artifact import MISSING, ArtifactSignature, verify_artifact

    a = v["inputs"]["artifact"]
    return verify_artifact(
        ArtifactSignature(
            alg=a["alg"],
            key_id=a["key_id"],
            purpose=a["purpose"],
            sig=a["sig"],
            signed_bytes=bytes.fromhex(a["signed_bytes_hex"]),
            claimed_time=a["claimed_time"],
            embedded_public_key=a.get("embedded_public_key", MISSING),
            time_proof=a.get("time_proof", MISSING),
        ),
        _ctx(v["inputs"]),
    )


def run_envelope_case(v):
    from quoxproof.cose import verify_cose_sign1
    from quoxproof.verify_artifact import verify_json_envelope

    inp = v["inputs"]
    env = inp["envelope"]
    ctx = _ctx(inp)
    if env["form"] == "json":
        return verify_json_envelope(env["json"], ctx, purpose=inp["purpose"], claimed_time=inp["claimed_time"])
    if env["form"] == "cose_sign1":
        return verify_cose_sign1(
            bytes.fromhex(env["cose_hex"]), ctx, purpose=inp["purpose"], claimed_time=inp["claimed_time"]
        )
    raise AssertionError(f"unknown envelope form {env['form']}")


KEYSET_CASES = [pytest.param(v, id=f"{v['name']}->{v['expected_result_code']}") for v in load("keyset/cases.json")["vectors"]]
ENVELOPE_FILE = load("envelope/cases.json")
ENVELOPE_CASES = [pytest.param(v, id=f"{v['name']}->{v['expected_result_code']}") for v in ENVELOPE_FILE["vectors"]]


@pytest.mark.parametrize("vec", KEYSET_CASES)
def test_keyset_case(vec):
    assert _summary(run_keyset_case(vec)) == _expected(vec)


# FND_01M94FSW3660KZSME43G4ZJ9K4: every pinned root must sign the set. Same
# shape and rule engine as keyset/cases.json, kept in its own file.
ROTATION_CASES = [pytest.param(v, id=f"{v['name']}->{v['expected_result_code']}") for v in load("keyset/root-rotation-cases.json")["vectors"]]


def test_root_rotation_vectors_present():
    assert len(ROTATION_CASES) > 0


@pytest.mark.parametrize("vec", ROTATION_CASES)
def test_root_rotation_case(vec):
    assert _summary(run_keyset_case(vec)) == _expected(vec)


@pytest.mark.parametrize("vec", ENVELOPE_CASES)
def test_envelope_case(vec):
    assert _summary(run_envelope_case(vec)) == _expected(vec)


def _active_key():
    keys = load("keyset/test-keys.json")["keys"]
    k = next(k for k in keys if k["name"] == "active")
    return k, _priv_from_seed(k["seed_hex"])


def test_sign_cose_sign1_reproduces_cose_valid_exactly():
    from quoxproof.cose import sign_cose_sign1

    k, priv = _active_key()
    v = next(x for x in ENVELOPE_FILE["vectors"] if x["name"] == "COSE_VALID")
    out = sign_cose_sign1(ENVELOPE_FILE["message"], key_id=k["key_id"], private_key=priv, content_type=ENVELOPE_FILE["content_type"])
    assert out.hex() == v["inputs"]["envelope"]["cose_hex"]


def test_sign_json_envelope_reproduces_json_valid_exactly():
    from quoxproof.verify_artifact import sign_json_envelope

    k, priv = _active_key()
    v = next(x for x in ENVELOPE_FILE["vectors"] if x["name"] == "JSON_VALID")
    assert sign_json_envelope(ENVELOPE_FILE["message"], key_id=k["key_id"], private_key=priv) == v["inputs"]["envelope"]["json"]


def test_message_jcs_hex_matches():
    from quoxproof.jcs import jcs_bytes

    assert jcs_bytes(ENVELOPE_FILE["message"]).hex() == ENVELOPE_FILE["message_jcs_hex"]


def test_readme_present():
    with open(os.path.join(DIR, "README.md"), encoding="utf-8") as fh:
        assert "Trust vectors" in fh.read()


# --- fixture copy integrity ---------------------------------------------------
HANDLED = [
    r"^canon/jcs/.+\.json$",
    r"^canon/legacy/ward-pipe-v0\.1\.json$",
    r"^canon/legacy/(quox-sortkeys-v1|volt-canonical-src|volt-sdk-canonical)\.json$",
    r"^keyset/(test-keys|keyset-valid|cases)\.json$",
    r"^keyset/root-rotation-cases\.json$",
    r"^envelope/cases\.json$",
    r"^canon/ward-canon-1/cases\.json$",
    r"^chain/cases\.json$",
    r"^README\.md$",
]


def test_every_fixture_file_matches_its_pinned_sha256():
    for rel, h in MANIFEST["files"].items():
        with open(os.path.join(DIR, rel), "rb") as fh:
            assert hashlib.sha256(fh.read()).hexdigest() == h, rel


def test_every_fixture_file_has_a_handler():
    for rel in FILES:
        assert any(re.match(p, rel) for p in HANDLED), rel


def test_vector_counts_match_the_addendum():
    # Draft addendum 2026-11-21: canon/jcs 69, keyset 27, envelope 11; Addendum 2
    # (strict times, required-null fields, depth 128, strict COSE text) adds
    # canon/jcs 12, keyset 36, envelope 10.
    assert len(JCS_VECTORS) == 81
    assert len(KEYSET_CASES) == 63
    assert len(ENVELOPE_CASES) == 21
    # TRUST-LAYER P9 (README "P9 vectors"): ward-canon-1 102, chain 78 (1 + 4 nfc_undecidable, + 9 window_*).
    assert len(WARD_CANON_VECTORS) == 102
    assert len(CHAIN_CASES) == 78
