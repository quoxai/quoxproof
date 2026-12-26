"""The L2 "witnessed" rung: a WARD chain, signed by a key the caller pinned, holds this checkpoint."""
import base64
import copy
import json

import pytest

from quoxproof import cli
from quoxproof.chain import GENESIS_PREV_HASH, ward_chain_hash_v0_1, ward_chain_hash_v0_2, ward_genesis_hash
from quoxproof.crypto import generate_keypair, raw_public_key_b64, sign_hash
from quoxproof.receipt import build_receipt
from quoxproof.tip import build_tip
from quoxproof.verify import verify_chain

CHAIN = "ward:plugin/quoxproof/org/org_a"


def _receipts(kp, n=3):
    out, prev = [], GENESIS_PREV_HASH
    for i in range(1, n + 1):
        r = build_receipt(keypair=kp, seq=i, prev_hash=prev, session_id="s", tool_name=f"t{i}", inputs={"a": i},
                          output=i, status="ok", error=None, duration_ms=1)
        prev = r["receipt_hash"]
        out.append(r)
    return out


def _entry(seq, prev, source_id, payload_hash):
    e = {"ward_version": "0.2", "ward_entry_id": f"E{seq}", "chain_id": CHAIN, "seq": seq,
         "witnessed_at": f"2026-12-26T01:00:0{seq}.000Z", "source_kind": "EXTERNAL", "source_id": source_id,
         "payload_hash": payload_hash, "prev_chain_hash": prev, "issuer_id": "ward-issuer"}
    return {**e, "chain_hash": ward_chain_hash_v0_2(e)}


def _ward_tip(kp, entry, key_id):
    return {"tip_id": f"T{entry['seq']}", "chain_id": CHAIN, "tip_seq": entry["seq"], "tip_chain_hash": entry["chain_hash"],
            "entry_count": entry["seq"], "created_at": "2026-12-26T01:01:00.000Z", "key_id": key_id,
            "sig": sign_hash(entry["chain_hash"], kp.private_key)}


class World:
    """Receipts with a checkpoint, and a witness chain of three entries: another one, ours, another one."""

    def __init__(self):
        self.dev, self.ward = generate_keypair(), generate_keypair()
        self.receipts = _receipts(self.dev)
        self.tip = build_tip(self.dev, "s", self.receipts)
        self.key = raw_public_key_b64(self.ward.public_key)
        self.build(self.tip["tip_id"], self.tip["tip_chain_hash"])

    def build(self, source_id, payload_hash, tip_at=3, signer=None, key_id=None):
        """key_id is what the tip claims: the witness's own by default, whoever really signed it."""
        entries, prev = [], ward_genesis_hash(CHAIN)
        for seq, (sid, h) in enumerate([("other-1", "a" * 64), (source_id, payload_hash), ("other-2", "b" * 64)], 1):
            entries.append(_entry(seq, prev, sid, h))
            prev = entries[-1]["chain_hash"]
        self.witness = {"chain_id": CHAIN, "entries": entries, "tips": [
            _ward_tip(signer or self.ward, entries[tip_at - 1], key_id or self.ward.key_id)]}

    def rung(self, **kw):
        args = {"tip": self.tip, "witness": self.witness, "witness_public_key_b64": self.key, **kw}
        res = verify_chain(self.receipts, **args)
        assert res["status"] == "INTACT"  # the witness never changes the verdict on the receipts themselves
        return res["trust_ladder"]["witnessed"]


@pytest.fixture
def w():
    return World()


def test_a_checkpoint_in_a_signed_chain_is_witnessed(w):
    assert w.rung() == {"available": True, "verified": True, "chain_id": CHAIN, "seq": 2, "ward_entry_id": "E2",
                        "witnessed_at": "2026-12-26T01:00:02.000Z", "from_genesis": True}


def test_no_witness_file_reads_as_before(w):
    rung = w.rung(witness=None, witness_public_key_b64=None)
    assert rung["available"] is False and "verified" not in rung


def test_a_key_inside_the_file_is_never_used(w):
    w.witness["public_key"] = w.key
    rung = w.rung(witness_public_key_b64=None)
    assert (rung["verified"], rung["reason"]) == (False, "no_witness_key")


def test_signed_by_another_key_is_refused(w):
    w.build(w.tip["tip_id"], w.tip["tip_chain_hash"], signer=generate_keypair())
    assert (w.rung()["verified"], w.rung()["reason"]) == (False, "witness_chain_TIP_SIGNATURE_INVALID")


def test_a_tip_that_names_another_key_is_refused(w):
    other = generate_keypair()
    w.build(w.tip["tip_id"], w.tip["tip_chain_hash"], signer=other, key_id=other.key_id)
    assert (w.rung()["verified"], w.rung()["reason"]) == (False, "witness_chain_KEY_ID_MISMATCH")


def test_witnessing_yourself_does_not_count(w):
    w.build(w.tip["tip_id"], w.tip["tip_chain_hash"], signer=w.dev)
    rung = w.rung(witness_public_key_b64=raw_public_key_b64(w.dev.public_key))
    assert (rung["verified"], rung["reason"]) == (False, "witness_key_signed_the_receipts")


def test_a_checkpoint_signed_by_the_witness_key_does_not_count_either(w):
    w.tip = build_tip(w.ward, "s", w.receipts)
    w.build(w.tip["tip_id"], w.tip["tip_chain_hash"])
    assert w.rung()["reason"] == "witness_key_signed_the_receipts"


def test_a_signature_that_stops_before_our_entry_does_not_cover_it(w):
    w.build(w.tip["tip_id"], w.tip["tip_chain_hash"], tip_at=1)
    assert (w.rung()["verified"], w.rung()["reason"]) == (False, "entry_not_covered_by_a_signed_tip")


def test_an_unsigned_tip_is_refused(w):
    del w.witness["tips"][0]["sig"]
    assert w.rung()["verified"] is False


def test_an_unsigned_later_tip_does_not_borrow_an_earlier_signature(w):
    first = _ward_tip(w.ward, w.witness["entries"][0], w.ward.key_id)
    del w.witness["tips"][0]["sig"]
    w.witness["tips"].insert(0, first)
    assert w.rung()["verified"] is False


@pytest.mark.parametrize("source_id, payload_hash", [("ours", "c" * 64), ("someone-else", None)])
def test_another_hash_or_another_checkpoint_id_is_not_ours(w, source_id, payload_hash):
    w.build(w.tip["tip_id"] if source_id == "ours" else source_id, payload_hash or w.tip["tip_chain_hash"])
    assert w.rung()["reason"] == "checkpoint_not_in_witness_chain"


def test_an_edited_entry_breaks_the_witness_chain(w):
    w.witness["entries"][0]["payload_hash"] = "d" * 64
    rung = w.rung()
    assert rung["verified"] is False and rung["reason"].startswith("witness_chain_")


def test_a_window_counts_when_its_signed_tip_covers_the_entry(w):
    w.witness["entries"] = w.witness["entries"][1:]
    rung = w.rung()
    assert (rung["verified"], rung["from_genesis"]) == (True, False)


def test_a_tip_outside_the_window_covers_nothing(w):
    w.build("other-3", "c" * 64)  # ours is only entry 4; the signed tip is at 3
    late = _entry(4, w.witness["entries"][2]["chain_hash"], w.tip["tip_id"], w.tip["tip_chain_hash"])
    w.witness["entries"] = [*w.witness["entries"][1:], late]
    w.witness["tips"].append({"tip_id": "far", "tip_seq": 99, "tip_chain_hash": "e" * 64, "sig": "AAAA"})
    assert (w.rung()["verified"], w.rung()["reason"]) == (False, "entry_not_covered_by_a_signed_tip")


@pytest.mark.parametrize("skip", [0, 1])
def test_a_file_that_names_another_chain_is_refused(w, skip):
    w.witness["entries"] = w.witness["entries"][skip:]
    w.witness["chain_id"] = "ward:org/some-famous-witness"
    assert (w.rung()["verified"], w.rung()["reason"]) == (False, "witness_chain_id_mismatch")


def _legacy(w, source_id):
    """Rebuild the witness chain as ward_version 0.1, where the hash joins the fields with "|"."""
    w.build(source_id, w.tip["tip_chain_hash"])
    prev = ward_genesis_hash(CHAIN)
    for e in w.witness["entries"]:
        e.update(ward_version="0.1", prev_chain_hash=prev)
        prev = e["chain_hash"] = ward_chain_hash_v0_1(e)
    w.witness["tips"] = [_ward_tip(w.ward, w.witness["entries"][2], w.ward.key_id)]


def test_a_plain_0_1_entry_still_counts(w):
    _legacy(w, w.tip["tip_id"])
    assert (w.rung()["verified"], w.rung()["witnessed_at"]) == (True, "2026-12-26T01:00:02.000Z")


def test_a_0_1_entry_cut_in_other_places_cannot_change_the_date(w):
    _legacy(w, "2020-01-01T00:00:00.000Z|VOLT|" + w.tip["tip_id"])
    e = w.witness["entries"][1]
    e.update(ward_entry_id="|".join([e["ward_entry_id"], e["witnessed_at"], e["source_kind"]]),
             witnessed_at="2020-01-01T00:00:00.000Z", source_kind="VOLT", source_id=w.tip["tip_id"])
    assert ward_chain_hash_v0_1(e) == e["chain_hash"]  # the same genuine signed hash
    assert (w.rung()["verified"], w.rung()["reason"]) == (False, "witness_entry_ambiguous")


@pytest.mark.parametrize("field", ["ward_entry_id", "witnessed_at"])
def test_a_0_1_entry_with_the_separator_in_any_field_is_refused(w, field):
    _legacy(w, w.tip["tip_id"])
    e, last = w.witness["entries"][1:]
    e[field] += "|x"
    e["chain_hash"] = last["prev_chain_hash"] = ward_chain_hash_v0_1(e)
    last["chain_hash"] = ward_chain_hash_v0_1(last)
    w.witness["tips"] = [_ward_tip(w.ward, last, w.ward.key_id)]
    assert (w.rung()["verified"], w.rung()["reason"]) == (False, "witness_entry_ambiguous")


@pytest.mark.parametrize("skip", [0, 1])
@pytest.mark.parametrize("bad", [{}, [1], None, "3", True, 10**400])
def test_a_tip_or_entry_number_that_is_not_a_number_is_malformed(w, skip, bad):
    w.witness["entries"] = w.witness["entries"][skip:]
    whole = copy.deepcopy(w.witness)
    w.witness["tips"].insert(0, {**w.witness["tips"][0], "tip_seq": bad})
    assert (w.rung()["verified"], w.rung()["reason"]) == (False, "witness_file_malformed")
    whole["entries"][-1]["seq"] = bad
    rung = w.rung(witness=whole)
    assert (rung["verified"], rung["reason"]) == (False, "witness_file_malformed")


def test_receipts_added_after_the_checkpoint_are_not_witnessed(w):
    w.receipts = _receipts(w.dev, 3)
    more = build_receipt(keypair=w.dev, seq=4, prev_hash=w.receipts[-1]["receipt_hash"], session_id="s", tool_name="t4",
                         inputs={}, output=4, status="ok", error=None, duration_ms=1)
    w.receipts.append(more)
    assert (w.rung()["verified"], w.rung()["reason"]) == (False, "checkpoint_does_not_match_receipts")


def test_a_witness_without_a_checkpoint_says_so(w):
    assert w.rung(tip=None)["reason"] == "no_checkpoint"


def test_broken_receipts_are_never_witnessed(w):
    w.receipts[1]["tool_name"] = "forged"
    res = verify_chain(w.receipts, tip=w.tip, witness=w.witness, witness_public_key_b64=w.key)
    assert res["status"] == "BROKEN"
    assert "witnessed" not in res.get("trust_ladder", {})


@pytest.mark.parametrize("bad", [[], "x", 7, {}, {"chain_id": CHAIN}, {"chain_id": CHAIN, "entries": "x", "tips": []},
                                 {"chain_id": CHAIN, "entries": [None], "tips": [None]}, {"chain_id": 5, "entries": [], "tips": []}])
def test_a_malformed_witness_is_refused_without_an_error(w, bad):
    assert w.rung(witness=bad)["verified"] is False


@pytest.mark.parametrize("key", ["", "not base64!", base64.b64encode(b"short").decode()])
def test_a_bad_witness_key_is_refused_without_an_error(w, key):
    assert (w.rung(witness_public_key_b64=key)["verified"], w.rung(witness_public_key_b64=key)["reason"]) == (False, "no_witness_key" if not key else "witness_key_invalid")


def _run(w, tmp_path, capsys, *extra):
    r, t, f = tmp_path / "s.ndjson", tmp_path / "s.tip.json", tmp_path / "witness.json"
    r.write_text("".join(json.dumps(x) + "\n" for x in w.receipts), encoding="utf-8")
    t.write_text(json.dumps(w.tip), encoding="utf-8")
    f.write_text(json.dumps(w.witness), encoding="utf-8")
    code = cli.main(["verify", str(r), "--tip", str(t), "--witness", str(f), *extra])
    return code, capsys.readouterr().out


def test_cli_prints_who_and_when(w, tmp_path, capsys):
    code, out = _run(w, tmp_path, capsys, "--witness-key", w.key)
    assert code == 0
    assert f"witnessed: yes  ({CHAIN} seq 2, 2026-12-26T01:00:02.000Z)" in out


def test_cli_fails_when_the_witness_was_asked_for_and_does_not_hold(w, tmp_path, capsys):
    code, out = _run(w, tmp_path, capsys)
    assert code == 1
    assert "witnessed: NO  (no_witness_key)" in out


def test_the_inputs_are_not_changed(w):
    before = copy.deepcopy((w.receipts, w.tip, w.witness))
    w.rung()
    assert before == (w.receipts, w.tip, w.witness)
