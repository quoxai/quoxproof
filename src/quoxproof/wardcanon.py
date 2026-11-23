"""Canonical profile ``ward-canon-1`` (WARD SPEC 3.2, WARD-CANON-1), strict.

Used for every WARD v0.2 hash (the SPEC 4.4 chain hash body). A Python port of
the Go verifier's ``wardcanon`` package and of ward-sdk ``canonicalize`` since
ward-sdk 79c9578; all three are held to the shared vectors in
tests/fixtures/trust/canon/ward-canon-1/.

1. UTF-8, no insignificant whitespace, minimal string escaping (the escaping
   of RFC 8785 and JSON.stringify).
2. Object member names sorted by their UTF-8 bytes (U+E000 sorts before
   U+10000), at every level.
3. Strings and member names must be well-formed Unicode (LONE_SURROGATE) and
   already in NFC (NON_NFC); refused, never repaired.
4. Numbers must be integers (NON_INTEGER) within +-(2^53 - 1)
   (INTEGER_RANGE); NaN and infinities are NON_FINITE.
5. Duplicate member names are refused by the parser (:func:`ward_parse`,
   DUPLICATE_KEY).

Nesting deeper than 128 is DEPTH_EXCEEDED (the container counts: ``[]`` is 1).

NFC is decided by :mod:`quoxproof.nfc`: fully with :mod:`unicodedata` on a
tested Unicode version; on any other version only as far as the Go verifier
decides it (Latin-1 tables), and a string it cannot decide is refused as
NFC_UNVERIFIABLE (never an accept, never NON_NFC). A definite failure anywhere
in a value is reported in preference to an undecidable string, as in Go.

Error order follows the reference: within an object every member name is
checked first, then the values in sorted order; the first failure wins.

This is distinct from :mod:`quoxproof.canonical`, the receipt canonicaliser,
which still serialises finite non-integers (the pre-79c9578 ward-sdk form)
because existing receipt hashes depend on it.
"""

from __future__ import annotations

import math
import unicodedata
from typing import Any

from . import nfc as _nfc
from .jcs import JcsError, parse_jcs_json

__all__ = [
    "WardCanonError",
    "WARD_CANON_MAX_DEPTH",
    "MAX_SAFE_INTEGER",
    "ward_canonicalize",
    "ward_canonical_bytes",
    "ward_parse",
    "format_ward_integer",
    "is_nfc",
    "repair_pairs",
]

#: Nesting limit (CANON.md section 3); deeper is DEPTH_EXCEEDED.
WARD_CANON_MAX_DEPTH = 128

#: 2^53 - 1 (SPEC 3.2 rule 4).
MAX_SAFE_INTEGER = 2**53 - 1

_SHORT = {0x22: '\\"', 0x5C: "\\\\", 0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r"}


class WardCanonError(ValueError):
    """Refusal under ward-canon-1; ``code`` is the shared vector code.

    Codes: DUPLICATE_KEY, NON_FINITE, INTEGER_RANGE, NON_INTEGER,
    LONE_SURROGATE, NON_NFC, NFC_UNVERIFIABLE, DEPTH_EXCEEDED, UNSUPPORTED_VALUE,
    PARSE_ERROR.
    """

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code


def repair_pairs(s: str) -> str:
    """Combine surrogate pairs held as two code points; lone surrogates stay.

    A Python str can carry surrogate code points (a ``$utf16`` vector, a JSON
    ``\\ud83d\\ude00`` escape); this gives the string JavaScript sees.
    """
    if not any(0xD800 <= ord(c) <= 0xDFFF for c in s):
        return s
    return s.encode("utf-16-be", "surrogatepass").decode("utf-16-be", "surrogatepass")


def _has_lone_surrogate(s: str) -> bool:
    return any(0xD800 <= ord(c) <= 0xDFFF for c in s)


def is_nfc(s: str) -> bool:
    """True when ``s`` (well-formed) is in NFC under the running :mod:`unicodedata`.

    Machine-dependent; the canonicaliser and the chain walker decide through
    :func:`quoxproof.nfc.check_nfc` instead.
    """
    return unicodedata.normalize("NFC", s) == s


def format_ward_integer(x: Any) -> str:
    """Serialise a WARD integer: exact decimal, no sign on zero, no fraction, no exponent."""
    if isinstance(x, bool) or not isinstance(x, (int, float)):
        raise WardCanonError("UNSUPPORTED_VALUE", f"{type(x).__name__} is not a number")
    if isinstance(x, float):
        if not math.isfinite(x):
            raise WardCanonError("NON_FINITE", "non-finite number")
        if not x.is_integer():
            raise WardCanonError("NON_INTEGER", "ward-canon-1 defines no serialisation for a non-integer (SPEC 3.2 rule 4)")
        x = int(x)
    if abs(x) > MAX_SAFE_INTEGER:
        raise WardCanonError("INTEGER_RANGE", "integer outside +-(2^53 - 1) (SPEC 3.2 rule 4)")
    return str(x)


def _string(s: str) -> str:
    out = ['"']
    for ch in s:
        c = ord(ch)
        esc = _SHORT.get(c)
        if esc is not None:
            out.append(esc)
        elif c < 0x20:
            out.append("\\u%04x" % c)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


class _Encoder:
    def __init__(self, check_nfc: bool):
        self.check_nfc = check_nfc
        self.undecided = False

    def check(self, s: str) -> str:
        s = repair_pairs(s)
        if _has_lone_surrogate(s):
            raise WardCanonError("LONE_SURROGATE", "string contains an unpaired surrogate (SPEC 3.2 rule 3)")
        if self.check_nfc:
            d = _nfc.check_nfc(s)
            if d == _nfc.NOT_NFC:
                raise WardCanonError("NON_NFC", "string is not in NFC (SPEC 3.2 rule 3 rejects, never repairs)")
            if d == _nfc.UNKNOWN:
                self.undecided = True
        return s

    def value(self, v: Any, depth: int) -> str:
        if isinstance(v, (list, tuple, dict)) and depth + 1 > WARD_CANON_MAX_DEPTH:
            raise WardCanonError("DEPTH_EXCEEDED", f"nesting deeper than {WARD_CANON_MAX_DEPTH}")
        if v is None:
            return "null"
        if v is True:
            return "true"
        if v is False:
            return "false"
        if isinstance(v, (int, float)):
            return format_ward_integer(v)
        if isinstance(v, str):
            return _string(self.check(v))
        if isinstance(v, (list, tuple)):
            return "[" + ",".join(self.value(e, depth + 1) for e in v) + "]"
        if isinstance(v, dict):
            parts = []
            seen = set()
            for k, val in v.items():
                if not isinstance(k, str):
                    raise WardCanonError("UNSUPPORTED_VALUE", f"member name must be a string, got {type(k).__name__}")
                name = self.check(k)
                if name in seen:
                    raise WardCanonError("DUPLICATE_KEY", f"duplicate member name {name!r}")
                seen.add(name)
                parts.append((name.encode("utf-8"), name, val))
            parts.sort(key=lambda p: p[0])
            return "{" + ",".join(_string(name) + ":" + self.value(val, depth + 1) for _, name, val in parts) + "}"
        raise WardCanonError("UNSUPPORTED_VALUE", f"type {type(v).__name__} is not JSON")


def ward_canonicalize(value: Any, check_nfc: bool = True) -> str:
    """ward-canon-1 canonical JSON text of ``value``. Raises :class:`WardCanonError`.

    ``check_nfc=False`` skips only the NFC rule (for a caller that has already
    decided NFC itself); well-formedness is always required and the bytes never
    depend on the NFC rule, only acceptance does. On an untested Unicode version
    a string outside U+0000..U+00FF that the Latin-1 tables cannot decide is
    NFC_UNVERIFIABLE (:mod:`quoxproof.nfc`).
    """
    enc = _Encoder(check_nfc)
    out = enc.value(value, 0)
    if enc.undecided:
        raise WardCanonError(
            _nfc.NFC_UNVERIFIABLE,
            f"a string outside U+0000..U+00FF needs Unicode {sorted(_nfc.TESTED_UNIDATA)} to decide NFC "
            f"(running {_nfc.UNIDATA_VERSION}); refused, not accepted",
        )
    return out


def ward_canonical_bytes(value: Any, check_nfc: bool = True) -> bytes:
    """UTF-8 bytes of :func:`ward_canonicalize`."""
    return ward_canonicalize(value, check_nfc).encode("utf-8")


def ward_parse(text: str) -> Any:
    """Strict JSON parse for ward-canon-1 input (duplicate member names refused).

    The strict RFC 8259 parser of :mod:`quoxproof.jcs` (numbers as doubles,
    depth limit 128); its refusals are re-raised as :class:`WardCanonError`
    with the same code.
    """
    try:
        return parse_jcs_json(text)
    except JcsError as e:
        raise WardCanonError(e.code, str(e)) from None
