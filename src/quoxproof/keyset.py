"""Key set documents (TRUST-LAYER P1 draft sections 2 and 3).

A Python port of ward-sdk ``src/keyset.ts``, held to the same shared vectors.

A key set lists every signing key a deployment uses, each with purposes, a
validity window and a status (active | retired | revoked). It is signed by a
ROOT key pinned out of band; the signed bytes are
jcs-rfc8785(document minus set_signatures). A verifier never accepts a set
whose seq is lower than one it has already seen (caller-supplied
``last_seen_seq``).

key_id = hex(raw_public_key[0:8]). It is a lookup hint, never an authority: a
resolved key must re-derive to the key_id it was found under.

Ed25519 only; uses ``cryptography`` (already a quoxproof dependency).
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any, Iterable, Mapping, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .jcs import JcsError, jcs_bytes

__all__ = [
    "KeysetError",
    "decode_base64url",
    "encode_base64url",
    "parse_utc_time",
    "key_id_from_raw_public_key",
    "verify_ed25519",
    "parse_keyset",
    "keyset_signed_bytes",
    "verify_keyset",
    "resolve_key",
]


class KeysetError(ValueError):
    """``code`` is KEYSET_INVALID, KEYSET_SIGNATURE_INVALID or KEYSET_ROLLBACK."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code


_B64URL = re.compile(r"[A-Za-z0-9_-]*")
_HEX16 = re.compile(r"[0-9a-f]{16}")
# ASCII digits only ([0-9], never \d, which matches every Unicode decimal digit).
_RFC3339_UTC = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z")
#: Draft Addendum 2 rule 2: these key fields must be present, null when unset.
_REQUIRED_NULLABLE = ("not_after", "revoked_at", "revocation_reason")
MAX_SAFE_INTEGER = 2**53 - 1


def encode_base64url(b: bytes) -> str:
    """base64url without padding."""
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def decode_base64url(s: Any) -> Optional[bytes]:
    """Strict base64url (no padding) decode; None on any malformed or non-canonical input."""
    if not isinstance(s, str) or not _B64URL.fullmatch(s) or len(s) % 4 == 1:
        return None
    try:
        b = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except (binascii.Error, ValueError):
        return None
    return b if encode_base64url(b) == s else None


def _days_from_civil(y: int, m: int, d: int) -> int:
    y -= m <= 2
    era = (y if y >= 0 else y - 399) // 400
    yoe = y - era * 400
    doy = (153 * (m + (-3 if m > 2 else 9)) + 2) // 5 + d - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


_DAYS_IN_MONTH = (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)


def parse_utc_time(s: Any) -> Optional[int]:
    """Parse a time under the strict RFC 3339 UTC profile to epoch nanoseconds, or None.

    Draft Addendum 2 rule 1: ``YYYY-MM-DDTHH:MM:SS[.f{1,9}]Z``, ASCII digits,
    uppercase T and Z, no other offset, a real calendar day (no rollover),
    hour 00..23, second 00..59. The result keeps the full given precision
    (never truncated to milliseconds).
    """
    if not isinstance(s, str):
        return None
    m = _RFC3339_UTC.fullmatch(s)
    if not m:
        return None
    y, mo, d, hh, mi, ss = (int(g) for g in m.groups()[:6])
    if not (1 <= mo <= 12 and d >= 1 and hh <= 23 and mi <= 59 and ss <= 59):
        return None
    leap = y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)
    if d > (29 if mo == 2 and leap else _DAYS_IN_MONTH[mo - 1]):
        return None
    nanos = int(m.group(7).ljust(9, "0")) if m.group(7) else 0
    secs = ((_days_from_civil(y, mo, d) * 24 + hh) * 60 + mi) * 60 + ss
    return secs * 1_000_000_000 + nanos


def key_id_from_raw_public_key(raw: bytes) -> str:
    """key_id for an Ed25519 raw public key: hex of its first 8 bytes (draft section 2)."""
    return bytes(raw[:8]).hex()


def verify_ed25519(raw_pub: bytes, data: bytes, sig_b64u: Any) -> bool:
    """Verify an Ed25519 signature (base64url) over ``data`` with a raw public key. Never raises."""
    sig = decode_base64url(sig_b64u)
    if sig is None or len(sig) != 64 or len(raw_pub) != 32:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(bytes(raw_pub)).verify(sig, bytes(data))
        return True
    except (InvalidSignature, ValueError):
        return False


def _is_obj(v: Any) -> bool:
    return isinstance(v, dict)


def _is_num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _nullable_time(v: Any) -> bool:
    return v is None or parse_utc_time(v) is not None


def parse_keyset(doc: Any) -> dict:
    """Structural validation. Raises KeysetError('KEYSET_INVALID'). Does NOT check signatures."""

    def bad(m: str):
        raise KeysetError("KEYSET_INVALID", m)

    if not _is_obj(doc):
        bad("not an object")
    if doc.get("type") != "quox-keyset":
        bad('type must be "quox-keyset"')
    if not (_is_num(doc.get("version")) and doc.get("version") == 1):
        bad("version must be 1")
    if not isinstance(doc.get("issuer"), str) or not doc.get("issuer"):
        bad("issuer required")
    seq = doc.get("seq")
    if not (_is_num(seq) and float(seq).is_integer() and abs(seq) <= MAX_SAFE_INTEGER and seq >= 0):
        bad("seq must be a non-negative integer")
    if parse_utc_time(doc.get("issued_at")) is None:
        bad("issued_at must be RFC 3339 UTC")
    if not isinstance(doc.get("keys"), list):
        bad("keys must be an array")
    for e in doc["keys"]:
        if not _is_obj(e):
            bad("key entry must be an object")
        if not isinstance(e.get("key_id"), str) or not _HEX16.fullmatch(e["key_id"]):
            bad("key_id must be 16 lowercase hex")
        if e.get("alg") != "Ed25519":
            bad(f"unsupported key alg {e.get('alg')}")
        pub = decode_base64url(e.get("public_key"))
        if pub is None or len(pub) != 32:
            bad("public_key must be base64url of 32 bytes")
        p = e.get("purposes")
        if not isinstance(p, list) or not all(isinstance(x, str) for x in p):
            bad("purposes must be strings")
        for f in _REQUIRED_NULLABLE:
            if f not in e:
                bad(f"{f} must be present (null when unset)")
        if parse_utc_time(e.get("not_before")) is None:
            bad("not_before must be RFC 3339 UTC")
        if not _nullable_time(e.get("not_after")):
            bad("not_after must be RFC 3339 UTC or null")
        if e.get("status") not in ("active", "retired", "revoked"):
            bad("status must be active|retired|revoked")
        if not _nullable_time(e.get("revoked_at")):
            bad("revoked_at must be RFC 3339 UTC or null")
        if e.get("status") == "revoked" and e.get("revoked_at") is None:
            bad("revoked key needs revoked_at")
        if e.get("revocation_reason") is not None and not isinstance(e.get("revocation_reason"), str):
            bad("revocation_reason must be a string or null")
    sigs = doc.get("set_signatures")
    if not isinstance(sigs, list) or len(sigs) == 0:
        bad("set_signatures required")
    for s in sigs:
        if not (
            _is_obj(s)
            and isinstance(s.get("key_id"), str)
            and s.get("alg") == "Ed25519"
            and isinstance(s.get("sig"), str)
        ):
            bad("malformed set signature")
    return doc


def keyset_signed_bytes(doc: Mapping[str, Any]) -> bytes:
    """The exact bytes a key set's root signs: jcs-rfc8785(document minus set_signatures)."""
    body = {k: v for k, v in doc.items() if k != "set_signatures"}
    return jcs_bytes(body, producer_rules=False)


def _root_verifies(root: Any, s: Mapping[str, Any], data: bytes) -> bool:
    if not _is_obj(root) or root.get("alg") != "Ed25519" or root.get("key_id") != s["key_id"]:
        return False
    raw = decode_base64url(root.get("public_key"))
    if raw is None or len(raw) != 32 or key_id_from_raw_public_key(raw) != root["key_id"]:
        return False
    return verify_ed25519(raw, data, s["sig"])


def verify_keyset(doc: Any, pinned_roots: Iterable[Mapping[str, Any]], last_seen_seq: Optional[int] = None) -> dict:
    """Verify a key set: structure, a valid set signature by EVERY pinned root
    (each root must re-derive to its key_id; signatures by keys that are not
    pinned are ignored), and seq monotonicity. Raises KeysetError."""
    ks = parse_keyset(doc)
    try:
        data = keyset_signed_bytes(ks)
    except JcsError as e:
        raise KeysetError("KEYSET_INVALID", f"not canonicalisable: {e}") from None
    roots = list(pinned_roots or [])
    if not roots:
        raise KeysetError("KEYSET_SIGNATURE_INVALID", "no set signature verifies against a pinned root")
    # EVERY pinned root must have a valid set signature (KEYSET.md: a rotation
    # set is signed by the old root AND the new root). Signatures by keys that
    # are not pinned are ignored.
    for r in roots:
        if not any(_root_verifies(r, s, data) for s in ks["set_signatures"]):
            kid = r.get("key_id") if _is_obj(r) else None
            raise KeysetError("KEYSET_SIGNATURE_INVALID", f"pinned root {kid} has no valid set signature")
    if last_seen_seq is not None and ks["seq"] < last_seen_seq:
        raise KeysetError("KEYSET_ROLLBACK", f"seq {ks['seq']} is lower than last seen {last_seen_seq}")
    return ks


def resolve_key(ks: Mapping[str, Any], key_id: str):
    """Resolve a key_id in a verified key set.

    Returns ``("found", [(entry, raw_public_key), ...])`` with every entry
    listed under that key_id whose public key re-derives to it (a 64-bit
    collision yields more than one; the caller tries each), or
    ``("UNKNOWN_KEY", [])`` / ``("KEY_ID_MISMATCH", [])``. Purpose is checked
    by the caller so the draft section 4 rule order stays in one place.
    """
    listed = [k for k in ks["keys"] if k["key_id"] == key_id]
    if not listed:
        return "UNKNOWN_KEY", []
    cands = [(k, decode_base64url(k["public_key"])) for k in listed]
    cands = [(k, raw) for k, raw in cands if key_id_from_raw_public_key(raw) == key_id]
    if not cands:
        return "KEY_ID_MISMATCH", []
    return "found", cands
