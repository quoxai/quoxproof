"""NFC verdicts never depend on the machine (TRUST-LAYER-P9).

Unicode's Normalization Stability policy: a string whose code points are all
ASSIGNED in the local Unicode data has the same NFC status in every later
version, so it is decided with unicodedata whatever the version. A string
holding a code point unassigned locally (Cn, noncharacters excepted) is
refused as NFC_UNVERIFIABLE by verifiers and writers alike (never accepted,
never NON_NFC). The local version is reported for traceability only.
"""

import sys

import pytest

from quoxproof import nfc
from quoxproof.canonical import canonicalize as receipt_canonicalize
from quoxproof.canonical import is_well_formed_nfc
from quoxproof.chain import ward_chain_hash_v0_2, ward_genesis_hash, verify_ward_chain
from quoxproof.jcs import JcsError, jcs_canonicalize
from quoxproof.wardcanon import WardCanonError, ward_canonicalize

CYRILLIC = "привет"  # NFC, assigned since Unicode 1.1
CJK = "山田太郎"  # a Japanese name, NFC
CAFE = "café"
CAFE_NFD = "café"
NON_NFC_OUTSIDE = "Ḍ̇"  # not NFC (canonical reordering), all assigned
# U+1C89 CYRILLIC CAPITAL LETTER TJE: added in Unicode 16.0, so Cn in the data of Python 3.9 to 3.12
NEW_IN_16 = "Ᲊ"
# The Unicode data each supported Python ships, typed here and never read from the running one.
UNICODE_OF_PYTHON = {(3, 9): "13.0.0", (3, 10): "13.0.0", (3, 11): "14.0.0", (3, 12): "15.0.0"}
LOCAL_UNICODE = UNICODE_OF_PYTHON.get(sys.version_info[:2], "no Unicode version typed for this Python")
# One character per Unicode version that some supported Pythons know and others do not.
ADDED_IN = {
    "14.0.0": "\u061d",  # ARABIC END OF TEXT MARK
    "15.0.0": "\u0cf3",  # KANNADA SIGN COMBINING ANUSVARA ABOVE RIGHT
}
NONCHARS = "﷐￿\U0010ffff"


def code(fn):
    with pytest.raises((WardCanonError, JcsError)) as e:
        fn()
    return e.value.code


@pytest.fixture
def other_label(monkeypatch):
    monkeypatch.setattr(nfc, "UNIDATA_VERSION", "99.0.0")


@pytest.fixture
def older_data(monkeypatch):
    # Simulate local data that knows nothing above U+00FF.
    monkeypatch.setattr(nfc, "is_unassigned", lambda c: c > 0xFF and not nfc.is_noncharacter(c))


def test_local_unicode_data_is_the_one_typed_for_this_python():
    # The NEW_IN_16 tests below rely on data older than 16.0.0 (Python 3.9 to 3.12).
    assert nfc.UNIDATA_VERSION == LOCAL_UNICODE
    assert nfc.is_unassigned(ord(NEW_IN_16))


@pytest.mark.parametrize("label", [None, "other"])
def test_assigned_strings_decide_regardless_of_version_label(label, monkeypatch):
    if label:
        monkeypatch.setattr(nfc, "UNIDATA_VERSION", "99.0.0")
    assert nfc.check_nfc(CYRILLIC) == nfc.IS_NFC
    assert nfc.check_nfc(CJK) == nfc.IS_NFC
    assert nfc.check_nfc(NON_NFC_OUTSIDE) == nfc.NOT_NFC
    assert ward_canonicalize({"a": CJK}) == '{"a":"%s"}' % CJK
    assert code(lambda: ward_canonicalize({"a": NON_NFC_OUTSIDE})) == "NON_NFC"
    assert jcs_canonicalize({"a": CJK}) == '{"a":"%s"}' % CJK
    assert receipt_canonicalize(CYRILLIC) == '"%s"' % CYRILLIC


def test_noncharacters_are_decided():
    assert nfc.check_nfc(NONCHARS) == nfc.IS_NFC
    assert ward_canonicalize(NONCHARS) == '"%s"' % NONCHARS


def test_locally_unassigned_is_unverifiable():
    assert nfc.check_nfc(NEW_IN_16) == nfc.UNKNOWN
    assert code(lambda: ward_canonicalize({"a": NEW_IN_16})) == "NFC_UNVERIFIABLE"
    assert code(lambda: ward_canonicalize({NEW_IN_16: 1})) == "NFC_UNVERIFIABLE"
    with pytest.raises(WardCanonError) as e:
        ward_canonicalize("x" + NEW_IN_16)
    assert "U+1C89" in str(e.value) and "(%s)" % LOCAL_UNICODE in str(e.value)


def test_locally_unassigned_writers_refuse():
    assert code(lambda: jcs_canonicalize({"a": NEW_IN_16})) == "NFC_UNVERIFIABLE"
    assert jcs_canonicalize({"a": NEW_IN_16}, producer_rules=False) == '{"a":"%s"}' % NEW_IN_16
    assert not is_well_formed_nfc(NEW_IN_16)
    with pytest.raises(ValueError, match="NFC_UNVERIFIABLE"):
        receipt_canonicalize({"a": NEW_IN_16})
    with pytest.raises(ValueError, match="NFC_UNVERIFIABLE"):
        receipt_canonicalize({NEW_IN_16: 1})


def test_definite_failure_wins():
    assert code(lambda: ward_canonicalize({"a": NEW_IN_16, "b": 1.5})) == "NON_INTEGER"
    assert code(lambda: ward_canonicalize([NEW_IN_16, CAFE_NFD])) == "NON_NFC"


def test_check_nfc_false_still_encodes():
    assert ward_canonicalize({"a": NEW_IN_16}, check_nfc=False) == '{"a":"%s"}' % NEW_IN_16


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


def test_chain_assigned_intact_regardless_of_label(other_label):
    assert verify_ward_chain("c1", _chain(CJK))["status"] == "INTACT"
    assert verify_ward_chain("c1", _chain(CAFE))["status"] == "INTACT"


def test_chain_unassigned_unverifiable():
    r = verify_ward_chain("c1", _chain(NEW_IN_16))
    assert r["status"] == "UNVERIFIABLE"
    assert r["reason"] == "NFC_UNVERIFIABLE"
    assert r["details"]["field"] == "source_id"
    assert r["details"]["seq"] == 1
    assert r["details"]["unicode_version"] == LOCAL_UNICODE


def test_chain_unassigned_definite_failure_wins():
    entries = _chain(NEW_IN_16)
    entries[0]["chain_hash"] = "b" * 64
    r = verify_ward_chain("c1", entries)
    assert r["status"] == "BROKEN"
    assert r["reason"] == "CHAIN_HASH_MISMATCH"


# --- every shared vector under older local data: agree or refuse, never differ ---
def _non_latin1(x):
    if isinstance(x, str):
        return any(ord(c) > 0xFF for c in x)
    if isinstance(x, dict):
        return any(_non_latin1(k) or _non_latin1(v) for k, v in x.items())
    if isinstance(x, list):
        return any(_non_latin1(v) for v in x)
    return False


def test_older_data_ward_canon_vectors_agree_or_refuse(older_data):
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


# Under older data (nothing above U+00FF known), the exact result of every chain vector the
# reference decides differently, by the one precedence (CANON.md section 4): a decided failure
# gives that BROKEN reason, else the undecidable string gives UNVERIFIABLE NFC_UNVERIFIABLE.
# Every other vector agrees exactly. (status, reason, details.seq)
OLDER_DATA_CHAIN = {
    # the reference rejects the NFD string; undecided here, the stored hash still fails
    "schema_v0_2_nfd_source_id": ("BROKEN", "CHAIN_HASH_MISMATCH", 1),
    "v0_1_nfd_source_id_as_v0_2_schema_invalid": ("BROKEN", "CHAIN_HASH_MISMATCH", 1),
    # nothing decided fails
    "v0_2_cyrillic_nfc_intact": ("UNVERIFIABLE", "NFC_UNVERIFIABLE", 1),
    "v0_1_nfd_source_id_intact_warning": ("UNVERIFIABLE", "NFC_UNVERIFIABLE", 2),
    "v0_1_nfd_two_fields_intact_warnings": ("UNVERIFIABLE", "NFC_UNVERIFIABLE", 1),
    "nfc_undecidable_otherwise_intact": ("UNVERIFIABLE", "NFC_UNVERIFIABLE", 2),
    "nfc_undecidable_nfd_pair_otherwise_intact": ("UNVERIFIABLE", "NFC_UNVERIFIABLE", 2),
}


def test_older_data_chain_vectors_agree_or_refuse(older_data):
    from test_trust_vectors import CHAIN_FILE, _without_message, run_chain_case

    differ = {}
    agreed = 0
    for vec in CHAIN_FILE["vectors"]:
        got, want = run_chain_case(vec), vec["expected"]
        if _without_message(got) == _without_message(want):
            agreed += 1
            continue
        assert _non_latin1(vec["input"]["entries"]), vec["name"]
        differ[vec["name"]] = (got["status"], got.get("reason"), got.get("details", {}).get("seq"))
    assert differ == OLDER_DATA_CHAIN
    assert agreed == len(CHAIN_FILE["vectors"]) - len(OLDER_DATA_CHAIN)


# --- one precedence in every verifier, pinned by the shared nfc_undecidable vectors ---
def _strip_volatile(r):
    r = dict(r)
    if isinstance(r.get("details"), dict):
        r["details"] = {k: v for k, v in r["details"].items() if k not in ("message", "unicode_version")}
    return r


def test_nfc_undecidable_vectors_decided_failure_dominates(monkeypatch):
    # Decided failure -> that BROKEN reason; else an undecidable string -> UNVERIFIABLE
    # NFC_UNVERIFIABLE; else the verdict. The vector names the code points to treat as
    # locally unassigned; the expectation is exact, per verifier.
    from test_trust_vectors import CHAIN_FILE, run_chain_case

    vecs = [v for v in CHAIN_FILE["vectors"] if "nfc_undecidable" in v]
    assert len(vecs) >= 3
    for vec in vecs:
        cps = set(vec["nfc_undecidable"]["code_points"])
        with monkeypatch.context() as m:
            m.setattr(nfc, "is_unassigned", lambda c: c in cps)
            got = run_chain_case(vec)
        assert _strip_volatile(got) == vec["nfc_undecidable"]["expected_by_verifier"]["python"], vec["name"]
        # With the real data the same input gives the reference result.
        assert _strip_volatile(run_chain_case(vec)) == _strip_volatile(vec["expected"]), vec["name"]


def test_nfc_undecidable_canon_vectors_whole_string(monkeypatch):
    # One undecidable code point makes the whole string undecidable, even beside a
    # non-NFC Latin-1 pair: exact, per verifier.
    from test_trust_vectors import WARD_CANON_FILE, run_ward_canon

    vecs = [v for v in WARD_CANON_FILE["vectors"] if "nfc_undecidable" in v]
    assert len(vecs) >= 1
    for vec in vecs:
        cps = set(vec["nfc_undecidable"]["code_points"])
        with monkeypatch.context() as m:
            m.setattr(nfc, "is_unassigned", lambda c: c in cps)
            got = run_ward_canon(vec)
        assert got == vec["nfc_undecidable"]["expected_by_verifier"]["python"], vec["name"]
        assert run_ward_canon(vec) == vec["expect"], vec["name"]


# --- an older Python: decide what its Unicode data knows, refuse the rest, name its version ---
def _major(version):
    return int(version.split(".")[0])


@pytest.mark.parametrize("added", sorted(ADDED_IN))
def test_character_newer_than_this_python_is_refused_else_decided(added):
    ch = ADDED_IN[added]
    entries = _chain("x" + ch)
    if _major(LOCAL_UNICODE) >= _major(added):
        assert nfc.check_nfc(ch) == nfc.IS_NFC
        assert ward_canonicalize({"a": ch}) == '{"a":"%s"}' % ch
        assert jcs_canonicalize({"a": ch}) == '{"a":"%s"}' % ch
        assert receipt_canonicalize(ch) == '"%s"' % ch
        assert verify_ward_chain("c1", entries)["status"] == "INTACT"
        return
    assert nfc.check_nfc(ch) == nfc.UNKNOWN
    assert code(lambda: jcs_canonicalize({"a": ch})) == "NFC_UNVERIFIABLE"
    with pytest.raises(ValueError, match="NFC_UNVERIFIABLE"):
        receipt_canonicalize(ch)
    with pytest.raises(WardCanonError) as e:
        ward_canonicalize({"a": ch})
    assert e.value.code == "NFC_UNVERIFIABLE"
    assert "U+%04X is unassigned in this Unicode data (%s)" % (ord(ch), LOCAL_UNICODE) in str(e.value)
    r = verify_ward_chain("c1", entries)
    assert (r["status"], r["reason"]) == ("UNVERIFIABLE", "NFC_UNVERIFIABLE")
    assert r["details"]["unicode_version"] == LOCAL_UNICODE


@pytest.mark.parametrize("added", sorted(ADDED_IN))
def test_changed_entry_is_broken_even_with_a_character_this_python_does_not_know(added):
    entries = _chain("x" + ADDED_IN[added])
    entries[0]["payload_hash"] = "b" * 64
    r = verify_ward_chain("c1", entries)
    assert (r["status"], r["reason"]) == ("BROKEN", "CHAIN_HASH_MISMATCH")
