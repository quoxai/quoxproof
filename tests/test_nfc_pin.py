"""NFC is decided fully only on a tested Unicode version (TRUST-LAYER-P9).

On any other ``unicodedata`` version a string with a code point above U+00FF
is refused as NFC_UNVERIFIABLE (never accepted, never NON_NFC), the way the Go
verifier behaves, so verdicts across machines agree or refuse, never differ.
Latin-1-only strings, and the Latin-1 NFD pairs, are decided everywhere.
"""

import unicodedata

import pytest

from quoxproof import nfc
from quoxproof.chain import ward_chain_hash_v0_2, ward_genesis_hash, verify_ward_chain
from quoxproof.jcs import JcsError, jcs_canonicalize
from quoxproof.wardcanon import WardCanonError, ward_canonicalize

CYRILLIC = "привет"  # NFC on every version
CAFE = "café"  # Latin-1, NFC
CAFE_NFD = "café"  # a Latin-1 NFD pair: NOT NFC everywhere
NON_NFC_OUTSIDE = "Ḍ̇"  # D-dot-above + dot-below: not NFC, outside the Latin-1 tables


@pytest.fixture
def untested(monkeypatch):
    monkeypatch.setattr(nfc, "UNIDATA_VERSION", "99.0.0")


def code(fn):
    with pytest.raises((WardCanonError, JcsError)) as e:
        fn()
    return e.value.code


def test_tested_set_is_pinned():
    assert nfc.TESTED_UNIDATA == frozenset({"15.0.0"})


def test_running_python_is_a_tested_version():
    # The shared vectors are asserted unchanged only on a tested version; a
    # machine outside the set refuses instead, so this names the mismatch.
    assert unicodedata.unidata_version in nfc.TESTED_UNIDATA
    assert nfc.nfc_decidable()


def test_tested_version_decides_fully():
    assert nfc.check_nfc(CYRILLIC) == nfc.IS_NFC
    assert nfc.check_nfc(NON_NFC_OUTSIDE) == nfc.NOT_NFC
    assert ward_canonicalize({"a": CYRILLIC}) == '{"a":"%s"}' % CYRILLIC
    assert code(lambda: ward_canonicalize({"a": NON_NFC_OUTSIDE})) == "NON_NFC"


def test_latin1_pair_table_matches_go():
    assert len(nfc.LATIN1_NFD_PAIRS) == 53
    for base, mark, composed in nfc.LATIN1_NFD_PAIRS:
        assert unicodedata.normalize("NFC", chr(base) + chr(mark)) == chr(composed)


def test_untested_refuses_outside_latin1(untested):
    assert not nfc.nfc_decidable()
    assert nfc.check_nfc(CYRILLIC) == nfc.UNKNOWN
    assert code(lambda: ward_canonicalize({"a": CYRILLIC})) == "NFC_UNVERIFIABLE"
    assert code(lambda: ward_canonicalize({CYRILLIC: 1})) == "NFC_UNVERIFIABLE"
    # never NON_NFC outside the tables
    assert code(lambda: ward_canonicalize({"a": NON_NFC_OUTSIDE})) == "NFC_UNVERIFIABLE"


def test_untested_still_decides_latin1(untested):
    assert ward_canonicalize({"a": CAFE}) == '{"a":"café"}'
    assert code(lambda: ward_canonicalize({"a": CAFE_NFD})) == "NON_NFC"


def test_untested_definite_failure_wins(untested):
    assert code(lambda: ward_canonicalize({"a": CYRILLIC, "b": 1.5})) == "NON_INTEGER"
    assert code(lambda: ward_canonicalize([CYRILLIC, CAFE_NFD])) == "NON_NFC"


def test_untested_check_nfc_false_still_encodes(untested):
    assert ward_canonicalize({"a": CYRILLIC}, check_nfc=False) == '{"a":"%s"}' % CYRILLIC


def test_untested_jcs_producer(untested):
    assert code(lambda: jcs_canonicalize({"a": CYRILLIC})) == "NFC_UNVERIFIABLE"
    assert code(lambda: jcs_canonicalize({"a": CAFE_NFD})) == "NON_NFC"
    assert jcs_canonicalize({"a": CAFE}) == '{"a":"café"}'
    assert jcs_canonicalize({"a": CYRILLIC}, producer_rules=False) == '{"a":"%s"}' % CYRILLIC


def _chain(source_id, chain_id="c1"):
    fields = {
        "ward_version": "0.2",
        "ward_entry_id": "e1",
        "chain_id": chain_id,
        "seq": 1,
        "witnessed_at": "2026-11-23T00:00:00Z",
        "source_kind": "EXTERNAL",
        "source_id": source_id,
        "payload_hash": "a" * 64,
        "prev_chain_hash": ward_genesis_hash(chain_id),
        "issuer_id": "i1",
    }
    return [dict(fields, chain_hash=ward_chain_hash_v0_2(fields, check_nfc=False))]


def test_chain_tested_version_intact():
    assert verify_ward_chain("c1", _chain(CYRILLIC))["status"] == "INTACT"


def test_chain_untested_unverifiable(untested):
    r = verify_ward_chain("c1", _chain(CYRILLIC))
    assert r["status"] == "UNVERIFIABLE"
    assert r["reason"] == "NFC_UNVERIFIABLE"
    assert r["details"]["field"] == "source_id"
    assert r["details"]["seq"] == 1


def test_chain_untested_latin1_intact(untested):
    assert verify_ward_chain("c1", _chain(CAFE))["status"] == "INTACT"


def test_chain_untested_definite_failure_wins(untested):
    entries = _chain(CYRILLIC)
    entries[0]["chain_hash"] = "b" * 64
    r = verify_ward_chain("c1", entries)
    assert r["status"] == "BROKEN"
    assert r["reason"] == "CHAIN_HASH_MISMATCH"


# --- every shared vector on an untested version: agree or refuse, never differ ---
def _non_latin1(x):
    if isinstance(x, str):
        return any(ord(c) > 0xFF for c in x)
    if isinstance(x, dict):
        return any(_non_latin1(k) or _non_latin1(v) for k, v in x.items())
    if isinstance(x, list):
        return any(_non_latin1(v) for v in x)
    return False


def test_untested_ward_canon_vectors_agree_or_refuse(untested):
    from test_trust_vectors import WARD_CANON_FILE, run_ward_canon

    refused = agreed = 0
    for vec in WARD_CANON_FILE["vectors"]:
        got, want = run_ward_canon(vec), vec["expect"]
        if got == want:
            agreed += 1
            continue
        assert got == {"reject": "NFC_UNVERIFIABLE"}, vec["name"]
        assert vec["outside_latin1"], vec["name"]
        assert want.get("reject") in (None, "NON_NFC"), vec["name"]
        refused += 1
    assert refused > 0 and agreed > 0


def test_untested_chain_vectors_agree_or_refuse(untested):
    from test_trust_vectors import CHAIN_FILE, _without_message, run_chain_case

    refused = agreed = 0
    for vec in CHAIN_FILE["vectors"]:
        got, want = run_chain_case(vec), vec["expected"]
        if _without_message(got) == _without_message(want):
            agreed += 1
            continue
        assert got["status"] == "UNVERIFIABLE" and got["reason"] == "NFC_UNVERIFIABLE", vec["name"]
        assert _non_latin1(vec["input"]["entries"]), vec["name"]
        nfc_reject = want.get("reason") == "SCHEMA_INVALID" and want.get("details", {}).get("rule") == "nfc-well-formed"
        assert want["status"] in ("INTACT", "PARTIAL") or nfc_reject, vec["name"]
        refused += 1
    assert refused > 0 and agreed > 0
