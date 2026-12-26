"""Hash chains: QuoxProof receipts (VOLT section 7) and WARD chains (WARD SPEC 4).

Receipts
--------

Each receipt carries a ``prev_hash`` (the previous receipt's ``receipt_hash``,
or the genesis all-zeros hash for the first) and a ``receipt_hash`` computed as
SHA-256 over the canonical JSON of the receipt with its ``receipt_hash`` and
``sig`` fields removed. This is the same construction as volt-sdk ``eventHash`` /
``chainEvents``, so a QuoxProof chain is a VOLT event chain by another name.

WARD chains
-----------
:func:`verify_ward_chain` walks a WARD chain: genesis (SPEC 4.3), the
per-entry chain hash dispatched on ``ward_version`` (SPEC 16.1: ``"0.1"`` is
``ward-pipe-v0.1``, SPEC Appendix A; ``"0.2"`` is the ``ward-canon-1`` hash
body, SPEC 4.4), linkage, seq continuity, source uniqueness and tips
(VERIFICATION.md section 3). It mirrors the ward-sdk reference walker
(``verifyChain``) and the Go verifier step for step, so the shared vectors in
tests/fixtures/trust/chain/ give identical status, reason, details and
warnings. Recorded as is, from the reference:

- Step 0 (well-formedness) runs over every entry before anything else. For
  ``ward_version`` "0.1" entries the NFC / well-formed-Unicode rule and the
  ``::`` prohibition are warnings, not SCHEMA_INVALID (SPEC Appendix A); they
  are listed first in an INTACT result's warnings.
- The v0.1 hash uses the chain_id the walker was given; the v0.2 hash uses
  the entry's own chain_id.

NFC is decided by :mod:`quoxproof.nfc`: with :mod:`unicodedata` when every
code point is assigned in the local data. A hash-body string holding a locally
unassigned code point never yields INTACT: a definite failure elsewhere in the
walk is still reported (BROKEN), otherwise the result is status UNVERIFIABLE,
reason NFC_UNVERIFIABLE (details carry the local ``unicode_version``), as the
Go verifier does for its own undecidable strings.

Tip signatures: a public key the deployment resolved out of band
(``public_key``, the ward-sdk behaviour), or a key set (``keyset``, a
:class:`quoxproof.verify_artifact.TrustContext`): the tip's key_id resolved
through :mod:`quoxproof.keyset` and decided by the TRUST-LAYER P1 rule engine
with purpose ``ward-tip``, the tip_chain_hash text as signed bytes and
``created_at`` as the claimed time. ``public_key`` wins when both are given.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import math
import re
from typing import Any, List, Mapping, Optional, Sequence

from .canonical import canonicalize, sha256_hex
from .jcs import JcsError, es_number_to_string
from .keyset import key_id_from_raw_public_key
from . import nfc as _nfc
from .wardcanon import MAX_SAFE_INTEGER, WardCanonError, repair_pairs, ward_canonical_bytes

# VOLT SPEC section 7.2: the genesis (seq=1) receipt's prev_hash is 64 hex zeros.
GENESIS_PREV_HASH = "0" * 64

# Fields excluded from the hash body: the hash itself, and the signature over it.
_NON_BODY_FIELDS = ("receipt_hash", "sig")


def receipt_hash_body(receipt: Mapping[str, Any]) -> dict:
    """The receipt with ``receipt_hash`` and ``sig`` removed (the hash preimage)."""
    return {k: v for k, v in receipt.items() if k not in _NON_BODY_FIELDS}


def compute_receipt_hash(receipt: Mapping[str, Any]) -> str:
    """SHA-256 of the canonical JSON of the receipt's hash body."""
    return sha256_hex(canonicalize(receipt_hash_body(receipt)))


# ---------------------------------------------------------------------------
# WARD chains
# ---------------------------------------------------------------------------

#: SPEC 16.1 versions.
WARD_CURRENT_VERSION = "0.2"
WARD_LEGACY_VERSION = "0.1"

#: Key purpose a key set must list for a tip signing key.
WARD_TIP_PURPOSE = "ward-tip"

#: SPEC 9 source kinds.
WARD_SOURCE_KINDS = ("AEE", "AOCL", "VOLT", "WARD", "EXTERNAL")

_HASH_BODY_STRING_FIELDS = (
    "ward_version",
    "ward_entry_id",
    "chain_id",
    "witnessed_at",
    "source_kind",
    "source_id",
    "payload_hash",
    "prev_chain_hash",
    "issuer_id",
)

_HEX64 = re.compile(r"[0-9a-f]{64}")

_ABSENT: Any = object()


def _js_utf8(s: str) -> bytes:
    """Buffer.from(s, 'utf8'): surrogate pairs combined, a lone surrogate becomes U+FFFD."""
    s = repair_pairs(s)
    return "".join("�" if 0xD800 <= ord(c) <= 0xDFFF else c for c in s).encode("utf-8")


def _sha256_hex_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def ward_genesis_hash(chain_id: str) -> str:
    """SHA-256("WARD-GENESIS|" + chain_id), lowercase hex (SPEC 4.3)."""
    return _sha256_hex_bytes(_js_utf8("WARD-GENESIS|" + chain_id))


def _seq_text(seq: Any) -> str:
    return str(int(seq)) if isinstance(seq, float) and seq.is_integer() else str(seq)


def ward_chain_hash_v0_1(fields: Mapping[str, Any]) -> str:
    """ward-pipe-v0.1 chain hash (SPEC Appendix A). Deprecated by design; verify only.

    SHA-256 of prev | chain_id | seq | ward_entry_id | witnessed_at |
    source_kind | source_id | payload_hash; issuer_id and ward_version are not
    committed.
    """
    parts = [
        fields["prev_chain_hash"],
        fields["chain_id"],
        _seq_text(fields["seq"]),
        fields["ward_entry_id"],
        fields["witnessed_at"],
        fields["source_kind"],
        fields["source_id"],
        fields["payload_hash"],
    ]
    return _sha256_hex_bytes(_js_utf8("|".join(parts)))


def ward_hash_body(fields: Mapping[str, Any]) -> dict:
    """The SPEC 4.4 hash body: exactly the 10 committed members, seq as an integer."""
    body = {f: fields[f] for f in _HASH_BODY_STRING_FIELDS}
    seq = fields["seq"]
    body["seq"] = int(seq) if isinstance(seq, float) and seq.is_integer() else seq
    return body


def ward_chain_hash_v0_2(fields: Mapping[str, Any], check_nfc: bool = True) -> str:
    """WARD v0.2 chain hash (SPEC 4.4): SHA-256 of the ward-canon-1 bytes of the hash body.

    Raises :class:`quoxproof.wardcanon.WardCanonError` (NON_NFC, INTEGER_RANGE, ...).
    """
    return _sha256_hex_bytes(ward_canonical_bytes(ward_hash_body(fields), check_nfc))


# --- JavaScript-compatible value helpers (the reference is TypeScript) ------
def _get(o: Any, name: str) -> Any:
    return o.get(name, _ABSENT) if isinstance(o, dict) else _ABSENT


def _is_num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _str_or_empty(o: Any, name: str) -> str:
    v = _get(o, name)
    return repair_pairs(v) if isinstance(v, str) else ""


def _js_equal(a: Any, b: Any) -> bool:
    """JavaScript === on JSON values (objects and arrays are never equal)."""
    if a is _ABSENT or b is _ABSENT:
        return a is b
    if a is None or b is None:
        return a is None and b is None
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if _is_num(a) and _is_num(b):
        return a == b
    if isinstance(a, str) and isinstance(b, str):
        return repair_pairs(a) == repair_pairs(b)
    return False


def _js_number(v: Any) -> float:
    """The double JSON.parse gives for a JSON number: an integer too large for one is +-Infinity."""
    try:
        return float(v)
    except OverflowError:
        return math.inf if v > 0 else -math.inf


def _js_string(v: Any) -> str:
    """JavaScript String(v) for a JSON value, as used in template literals."""
    if v is _ABSENT:
        return "undefined"
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if _is_num(v):
        f = _js_number(v)
        if math.isnan(f):
            return "NaN"
        if math.isinf(f):
            return "Infinity" if f > 0 else "-Infinity"
        try:
            return es_number_to_string(f)
        except JcsError:  # pragma: no cover (finite here)
            return str(v)
    if isinstance(v, str):
        return repair_pairs(v)
    if isinstance(v, list):
        return ",".join("" if e is None else _js_string(e) for e in v)
    return "[object Object]"


def _js_truthy(v: Any) -> bool:
    if v is _ABSENT or v is None:
        return False
    if isinstance(v, bool):
        return v
    if _is_num(v):
        return v != 0 and not math.isnan(_js_number(v))
    if isinstance(v, str):
        return len(v) > 0
    return True


_NODE_B64 = {c: i for i, c in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")}
_NODE_B64["-"] = 62
_NODE_B64["_"] = 63


def _node_base64(s: str) -> bytes:
    """Buffer.from(s, 'base64'): both alphabets, other characters skipped,
    decoding stops at the first '=', trailing partial bits dropped."""
    out = bytearray()
    acc = 0
    bits = 0
    for ch in s:
        if ch == "=":
            break
        v = _NODE_B64.get(ch)
        if v is None:
            continue
        acc = (acc << 6) | v
        bits += 6
        if bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
            acc &= (1 << bits) - 1
    return bytes(out)


def _ed25519_verify(raw_pub: bytes, msg: bytes, sig: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if len(raw_pub) != 32 or len(sig) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(raw_pub).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def _std_b64_to_b64url(s: Any) -> str:
    """Strict standard base64 (as WARD tips carry) to unpadded base64url; "!" when it is not."""
    if not isinstance(s, str):
        return "!"
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return "!"
    if base64.b64encode(raw).decode("ascii") != s:
        return "!"
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


# --- Step 0 --------------------------------------------------------------------
def _well_formedness(e: Any, warnings: List[str], undecided: Optional[List[str]] = None) -> Optional[tuple]:
    """ward-sdk validateEntryWellFormedness: (field, rule, message) of the first
    failure, or None. A ward_version "0.1" entry's "::" and NFC findings are
    appended to ``warnings`` instead (SPEC Appendix A). The first hash-body
    field whose NFC cannot be decided (:mod:`quoxproof.nfc`) is appended to
    ``undecided``."""
    for f in _HASH_BODY_STRING_FIELDS:
        v = _get(e, f)
        if v is None:
            return (f, "no-null-hash-body-member", f"{f} is null")
        if not isinstance(v, str) or len(v) == 0:
            return (f, "required-field", f"{f} is missing or not a non-empty string")
    seq = _get(e, "seq")
    integral = isinstance(seq, int) or (isinstance(seq, float) and math.isfinite(seq) and seq.is_integer())
    if not _is_num(seq) or not integral or seq < 1 or seq > MAX_SAFE_INTEGER:
        return ("seq", "seq-range", f"seq must be an integer in [1, 2^53 - 1], got {_js_string(seq)}")
    for f in ("payload_hash", "prev_chain_hash", "chain_hash"):
        v = _get(e, f)
        if not isinstance(v, str) or not _HEX64.fullmatch(repair_pairs(v)):
            return (f, "hex64", f"{f} must be 64-char lowercase hex")
    kind = _str_or_empty(e, "source_kind")
    if kind not in WARD_SOURCE_KINDS:
        return ("source_kind", "enum", f"unrecognized source_kind: {kind}")
    legacy = _str_or_empty(e, "ward_version") == WARD_LEGACY_VERSION
    seq_text = _js_string(seq)
    if "::" in _str_or_empty(e, "chain_id"):
        if not legacy:
            return ("chain_id", "reserved-delimiter", 'chain_id MUST NOT contain "::" (SPEC §5.2)')
        warnings.append(
            f"entry seq {seq_text} is ward_version 0.1 and its chain_id contains the reserved \"::\"; "
            "accepted under the legacy hash scheme, where a v0.2 entry is SCHEMA_INVALID, and meta-chain "
            "references to this chain are ambiguous to parse (SPEC Appendix A)"
        )
    for f in _HASH_BODY_STRING_FIELDS:
        s = repair_pairs(_get(e, f))
        d = _nfc.NOT_NFC if any(0xD800 <= ord(c) <= 0xDFFF for c in s) else _nfc.check_nfc(s)
        if d == _nfc.UNKNOWN:
            if undecided is not None and not undecided:
                undecided.append(f)
            continue
        if d == _nfc.NOT_NFC:
            if not legacy:
                return (f, "nfc-well-formed", f"{f} is not well-formed Unicode in NFC (WARD-CANON-1 rule 3)")
            warnings.append(
                f"entry seq {seq_text} is ward_version 0.1 and its {f} is not well-formed Unicode in NFC; "
                "accepted under the legacy hash scheme, where a v0.2 entry is SCHEMA_INVALID (SPEC Appendix A)"
            )
    return None


def _fields(e: Any, chain_id: str, legacy: bool) -> dict:
    f = {n: _str_or_empty(e, n) for n in _HASH_BODY_STRING_FIELDS}
    f["seq"] = _get(e, "seq")
    if legacy:
        f["chain_id"] = chain_id
    return f


# --- the walk --------------------------------------------------------------------
def _details(*pairs) -> dict:
    """Build details, dropping members whose value is absent (a JS undefined)."""
    return {k: v for k, v in pairs if v is not _ABSENT}


def verify_ward_chain(
    chain_id: str,
    entries: Sequence[Any],
    *,
    tips: Optional[Sequence[Any]] = None,
    public_key: Optional[bytes] = None,
    expected_key_id: Optional[str] = None,
    keyset: Any = None,
    require_signatures: bool = False,
) -> dict:
    """Verify a WARD chain whose ``entries`` (parsed JSON objects) are ordered by seq.

    Returns a ward_verification_result dict in the ward-sdk shape:
    ``{status, chain_id, ...}`` with ``reason`` and ``details`` for BROKEN,
    PARTIAL or UNVERIFIABLE, and ward_version, entry_count, head_seq,
    head_chain_hash, genesis_verified, tips_verified, signatures_verified and
    warnings for INTACT. ``public_key`` is a raw 32-byte Ed25519 key; ``keyset``
    is a :class:`quoxproof.verify_artifact.TrustContext`. Never raises on bad
    entries. An empty chain is INTACT with head = genesis. UNVERIFIABLE
    (reason NFC_UNVERIFIABLE) only when a hash-body string holds a code point
    unassigned in the local Unicode data (see the module doc).
    """
    undecided: List[dict] = []
    r = _verify_ward_chain(
        chain_id,
        entries,
        undecided,
        tips=tips,
        public_key=public_key,
        expected_key_id=expected_key_id,
        keyset=keyset,
        require_signatures=require_signatures,
    )
    if undecided and r["status"] != "BROKEN":
        return {"status": "UNVERIFIABLE", "chain_id": chain_id, "reason": _nfc.NFC_UNVERIFIABLE, "details": undecided[0]}
    return r


def _verify_ward_chain(
    chain_id: str,
    entries: Sequence[Any],
    undecided: List[dict],
    *,
    tips: Optional[Sequence[Any]] = None,
    public_key: Optional[bytes] = None,
    expected_key_id: Optional[str] = None,
    keyset: Any = None,
    require_signatures: bool = False,
) -> dict:
    """:func:`verify_ward_chain`; the first undecidable NFC string's details go to ``undecided``."""
    genesis = ward_genesis_hash(chain_id)

    def broken(reason: str, details: dict) -> dict:
        return {"status": "BROKEN", "chain_id": chain_id, "reason": reason, "details": details}

    if len(entries) == 0:
        return {
            "status": "INTACT",
            "chain_id": chain_id,
            "ward_version": WARD_CURRENT_VERSION,
            "entry_count": 0,
            "head_seq": 0,
            "head_chain_hash": genesis,
            "genesis_verified": True,
            "tips_verified": 0,
            "signatures_verified": 0,
            "warnings": [],
        }

    # Step 0: every entry, before anything else.
    legacy_warnings: List[str] = []
    for e in entries:
        field_undecided: List[str] = []
        fail = _well_formedness(e, legacy_warnings, field_undecided)
        if fail is not None:
            field, rule, message = fail
            return broken(
                "SCHEMA_INVALID",
                _details(
                    ("seq", _get(e, "seq")),
                    ("ward_entry_id", _get(e, "ward_entry_id")),
                    ("field", field),
                    ("rule", rule),
                    ("message", message),
                ),
            )
        if field_undecided and not undecided:
            u = field_undecided[0]
            undecided.append(
                _details(
                    ("seq", _get(e, "seq")),
                    ("ward_entry_id", _get(e, "ward_entry_id")),
                    ("field", u),
                    ("unicode_version", _nfc.UNIDATA_VERSION),
                    ("message", f"{u}: {_nfc.unverifiable_message(repair_pairs(_get(e, u)))}"),
                )
            )

    # Step 1: genesis. A first entry with seq > 1 (Step 0 proved seq is an
    # integer >= 1) is an exported window: walked from its own start, which is
    # unanchored, so the best it reaches is PARTIAL WINDOWED; a decided failure
    # inside it is still BROKEN.
    first = entries[0]
    first_seq = _get(first, "seq")
    windowed = first_seq > 1
    if not windowed and _str_or_empty(first, "prev_chain_hash") != genesis:
        return broken("GENESIS_MISMATCH", _details(("expected", genesis), ("found", _get(first, "prev_chain_hash"))))

    # Steps 2 to 4.
    seen = set()
    prev = _str_or_empty(first, "prev_chain_hash") if windowed else genesis
    warnings = list(legacy_warnings)
    saw_current = False
    for i, e in enumerate(entries):
        seq = _get(e, "seq")
        eid = _get(e, "ward_entry_id")
        if seq != first_seq + i:
            return broken("SEQ_INVALID", _details(("expected_seq", first_seq + i), ("found_seq", seq), ("ward_entry_id", eid)))
        if _str_or_empty(e, "prev_chain_hash") != prev:
            return broken(
                "CHAIN_LINK_BROKEN",
                _details(("seq", seq), ("ward_entry_id", eid), ("expected_prev", prev), ("found_prev", _get(e, "prev_chain_hash"))),
            )
        version = _str_or_empty(e, "ward_version")
        if version == WARD_CURRENT_VERSION:
            saw_current = True
            try:
                # Step 0 already decided NFC for every hash-body string.
                computed = ward_chain_hash_v0_2(_fields(e, chain_id, False), check_nfc=False)
            except WardCanonError as err:
                return broken("SCHEMA_INVALID", _details(("seq", seq), ("ward_entry_id", eid), ("message", str(err))))
        elif version == WARD_LEGACY_VERSION:
            if saw_current:
                return broken(
                    "VERSION_DOWNGRADE",
                    _details(
                        ("seq", seq),
                        ("ward_entry_id", eid),
                        ("message", 'entry declares ward_version "0.1" after a "0.2" entry earlier in the chain'),
                    ),
                )
            computed = ward_chain_hash_v0_1(_fields(e, chain_id, True))
            wid, sid = _str_or_empty(e, "ward_entry_id"), _str_or_empty(e, "source_id")
            if "|" in wid or "|" in sid:
                warnings.append(
                    f"entry seq {_js_string(seq)} ({wid}) is ward_version 0.1 and its ward_entry_id or source_id "
                    'contains "|", exposing it to delimiter-injection collision under the legacy hash scheme '
                    "(SPEC Appendix A)"
                )
        else:
            return broken(
                "CHAIN_HASH_MISMATCH",
                _details(
                    ("seq", seq),
                    ("ward_entry_id", eid),
                    ("message", f"unrecognized ward_version: {version}"),
                    ("ward_version", _get(e, "ward_version")),
                ),
            )
        if computed != _str_or_empty(e, "chain_hash"):
            return broken(
                "CHAIN_HASH_MISMATCH",
                _details(
                    ("seq", seq),
                    ("ward_entry_id", eid),
                    ("expected_chain_hash", computed),
                    ("found_chain_hash", _get(e, "chain_hash")),
                ),
            )
        k = (_str_or_empty(e, "source_kind"), _str_or_empty(e, "source_id"))
        if k in seen:
            return broken(
                "DUPLICATE_SOURCE",
                _details(("seq", seq), ("source_kind", _get(e, "source_kind")), ("source_id", _get(e, "source_id"))),
            )
        seen.add(k)
        prev = _str_or_empty(e, "chain_hash")
    last = entries[-1]

    # Step 5: tips.
    if expected_key_id is None and public_key is not None:
        expected_key_id = key_id_from_raw_public_key(public_key)
    tips_verified = 0
    sigs_verified = 0
    tips_outside = []  # a window lists the tips it cannot check, never fails them
    for tip in tips or []:
        tip_seq = _get(tip, "tip_seq")
        at = next((x for x in entries if _js_equal(_get(x, "seq"), tip_seq)), None)
        if at is None and windowed:
            tips_outside.append(None if tip_seq is _ABSENT else tip_seq)
            continue
        if at is None:
            return {
                "status": "PARTIAL",
                "chain_id": chain_id,
                "reason": "INCOMPLETE_CHAIN",
                "details": _details(("verified_through_seq", len(entries)), ("tip_references_seq", tip_seq)),
            }
        at_hash = _str_or_empty(at, "chain_hash")
        tip_id = _get(tip, "tip_id")
        if not _js_equal(_get(tip, "tip_chain_hash"), at_hash):
            return broken(
                "TIP_MISMATCH",
                _details(("tip_id", tip_id), ("tip_seq", tip_seq), ("expected", at_hash), ("found", _get(tip, "tip_chain_hash"))),
            )
        tips_verified += 1
        key_id = _get(tip, "key_id")
        if key_id is not _ABSENT and expected_key_id is not None and not _js_equal(key_id, expected_key_id):
            return broken(
                "KEY_ID_MISMATCH",
                _details(("tip_id", tip_id), ("tip_seq", tip_seq), ("expected_key_id", expected_key_id), ("found_key_id", key_id)),
            )
        sig = _get(tip, "sig")
        signed = _js_truthy(sig)
        if require_signatures and not signed:
            return broken("SIGNATURE_REQUIRED", _details(("tip_id", tip_id), ("tip_seq", tip_seq)))
        if signed and public_key is not None:
            raw = _node_base64(repair_pairs(sig)) if isinstance(sig, str) else b""
            if not isinstance(sig, str) or not _ed25519_verify(bytes(public_key), _js_utf8(at_hash), raw):
                return broken("TIP_SIGNATURE_INVALID", _details(("tip_id", tip_id), ("tip_seq", tip_seq), ("key_id", key_id)))
            sigs_verified += 1
        elif signed and keyset is not None:
            res = _keyset_tip(tip, sig, at_hash, keyset)
            if res.result != "VALID":
                return broken(
                    "TIP_SIGNATURE_INVALID",
                    _details(("tip_id", tip_id), ("tip_seq", tip_seq), ("key_id", key_id), ("key_result", res.result)),
                )
            for w in list(res.notes) + list(res.warnings):
                warnings.append(f"tip {_js_string(tip_id)} key {res.key_id}: {w}")
            sigs_verified += 1
        elif signed:
            warnings.append(f"tip {_js_string(tip_id)} has a signature but no public key was provided for verification")
        elif key_id is not _ABSENT:
            warnings.append(
                f"tip {_js_string(tip_id)} declares key_id {_js_string(key_id)} but carries no signature (possible downgrade)"
            )
    if require_signatures and sigs_verified == 0:
        return broken("SIGNATURE_REQUIRED", {"message": "requireSignatures is set but no signature was verified"})
    if windowed:
        head_seq = _get(last, "seq")
        return {
            "status": "PARTIAL",
            "chain_id": chain_id,
            "reason": "WINDOWED",
            "details": {
                "message": (
                    f"window seq {_js_string(first_seq)}..{_js_string(head_seq)}: every link, seq and chain hash inside it "
                    "verified; its first entry is not anchored to genesis (its prev_chain_hash is not checked against "
                    "any earlier entry)"
                ),
                "window_from": first_seq,
                "window_to": head_seq,
                "unanchored_seq": first_seq,
                "unanchored_prev_chain_hash": _get(first, "prev_chain_hash"),
                "ward_version": _get(last, "ward_version"),
                "entry_count": len(entries),
                "head_seq": head_seq,
                "head_chain_hash": _get(last, "chain_hash"),
                "genesis_verified": False,
                "tips_verified": tips_verified,
                "signatures_verified": sigs_verified,
                "tips_outside_window": tips_outside,
                "warnings": warnings,
            },
        }
    return {
        "status": "INTACT",
        "chain_id": chain_id,
        "ward_version": _get(last, "ward_version"),
        "entry_count": len(entries),
        "head_seq": _get(last, "seq"),
        "head_chain_hash": _get(last, "chain_hash"),
        "genesis_verified": True,
        "tips_verified": tips_verified,
        "signatures_verified": sigs_verified,
        "warnings": warnings,
    }


def _keyset_tip(tip: Any, sig: Any, tip_hash: str, ctx: Any):
    """One signed tip through the key set: the P1 rule engine with purpose
    "ward-tip", signed bytes = the tip_chain_hash text, claimed time =
    created_at. A sig that is not strict standard base64 cannot verify."""
    from .verify_artifact import ArtifactSignature, verify_artifact

    return verify_artifact(
        ArtifactSignature(
            alg="Ed25519",
            key_id=_str_or_empty(tip, "key_id"),
            purpose=WARD_TIP_PURPOSE,
            sig=_std_b64_to_b64url(sig),
            signed_bytes=_js_utf8(tip_hash),
            claimed_time=_str_or_empty(tip, "created_at"),
        ),
        ctx,
    )
