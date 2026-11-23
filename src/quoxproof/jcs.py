"""Canonical profile ``jcs-rfc8785`` (TRUST-LAYER P1 draft section 1).

RFC 8785 JSON Canonicalization Scheme, plus the P1 producer rules. A Python
port of ward-sdk ``src/jcs.ts``; both are held to the shared vectors in
tests/fixtures/trust/canon/jcs/.

- Plain RFC 8785 (``producer_rules=False``) is what a verifier computes and
  what any third-party JCS implementation produces: ECMAScript
  Number::toString number form, object members sorted by UTF-16 code unit,
  lone surrogates and non-finite numbers refused.
- Producer rules (``producer_rules=True``, the default) additionally refuse
  strings and member names that are not NFC (decided by :mod:`quoxproof.nfc`:
  fully on a tested Unicode version, else NFC_UNVERIFIABLE outside Latin-1). The bytes of anything accepted
  are unchanged, so third-party JCS verifiers still interoperate.

Values follow the JavaScript model: every number is an IEEE 754 double. A
Python ``int`` is accepted only when it is exactly representable as a double
(so the bytes equal what JavaScript produces for the same value); anything
else is refused rather than silently rounded.

Duplicate member names (I-JSON, RFC 7493 2.3) cannot exist in a parsed dict,
so they are refused at the parse boundary by :func:`parse_jcs_json`.

No dependencies beyond the standard library.
"""

from __future__ import annotations

import math
import re
from decimal import Decimal
from typing import Any

from . import nfc as _nfc

__all__ = ["JcsError", "JCS_MAX_DEPTH", "jcs_canonicalize", "jcs_bytes", "parse_jcs_json", "es_number_to_string"]

#: Maximum JSON nesting depth for parse and canonicalise (draft Addendum 2
#: rule 3). Depth counts enclosing arrays and objects, the container itself
#: included: a scalar is 0, ``[]`` is 1, ``[[]]`` is 2. Deeper is DEPTH_EXCEEDED.
JCS_MAX_DEPTH = 128


class JcsError(ValueError):
    """Raised for any input the profile refuses; ``code`` is the shared vector code.

    Codes: DUPLICATE_KEY, NON_FINITE, LONE_SURROGATE, NON_NFC, NFC_UNVERIFIABLE, UNSUPPORTED_VALUE,
    PARSE_ERROR, DEPTH_EXCEEDED.
    """

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code


def _utf16_units(s: str) -> bytes:
    return s.encode("utf-16-be", "surrogatepass")


def _well_formed(s: str) -> str:
    """Return ``s`` with any surrogate pairs combined, or raise LONE_SURROGATE.

    A Python str may carry surrogate code points (from ``\\ud83d\\ude00`` in
    source, or a lone escape in JSON). Validation runs on the UTF-16 code
    units, exactly as JavaScript sees the string.
    """
    if not any(0xD800 <= ord(c) <= 0xDFFF for c in s):
        return s
    try:
        return _utf16_units(s).decode("utf-16-be")
    except UnicodeDecodeError:
        raise JcsError("LONE_SURROGATE", "string contains an unpaired surrogate") from None


_SHORT = {0x22: '\\"', 0x5C: "\\\\", 0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r"}


def _serialize_string(s: str, producer: bool) -> str:
    s = _well_formed(s)
    if producer:
        d = _nfc.check_nfc(s)
        if d == _nfc.NOT_NFC:
            raise JcsError("NON_NFC", f"string is not NFC (refused, never repaired): {s!r}")
        if d == _nfc.UNKNOWN:
            raise JcsError(
                _nfc.NFC_UNVERIFIABLE,
                f"NFC is decided only on Unicode {sorted(_nfc.TESTED_UNIDATA)} (running {_nfc.UNIDATA_VERSION}); "
                f"a string outside U+0000..U+00FF is refused: {s!r}",
            )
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


def es_number_to_string(v: float) -> str:
    """ECMA-262 Number::toString(v) for a finite double (RFC 8785 3.2.2.3)."""
    if not math.isfinite(v):
        raise JcsError("NON_FINITE", f"number {v!r} is not permitted")
    if v == 0:
        return "0"  # covers -0
    sign = "-" if v < 0 else ""
    # repr() is the shortest round-trip decimal (correctly rounded), the same
    # digit string ECMAScript requires; only the layout differs.
    _, digits_t, exp = Decimal(repr(abs(v))).as_tuple()
    digits = "".join(map(str, digits_t)).rstrip("0")
    exp += len("".join(map(str, digits_t))) - len(digits)
    k = len(digits)
    n = k + exp  # value = 0.digits * 10**n
    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        es = ("+" if e >= 0 else "-") + str(abs(e))
        body = (digits if k == 1 else digits[0] + "." + digits[1:]) + "e" + es
    return sign + body


def _too_deep():
    raise JcsError("DEPTH_EXCEEDED", f"nesting deeper than {JCS_MAX_DEPTH}")


def _serialize(v: Any, producer: bool, depth: int = 0) -> str:
    if isinstance(v, (list, tuple, dict)) and depth + 1 > JCS_MAX_DEPTH:
        _too_deep()
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        try:
            f = float(v)
        except OverflowError:
            raise JcsError("UNSUPPORTED_VALUE", f"integer {v} is not representable as a double") from None
        if int(f) != v:
            raise JcsError("UNSUPPORTED_VALUE", f"integer {v} is not exactly representable as a double")
        return es_number_to_string(f)
    if isinstance(v, float):
        return es_number_to_string(v)
    if isinstance(v, str):
        return _serialize_string(v, producer)
    if isinstance(v, (list, tuple)):
        return "[" + ",".join(_serialize(e, producer, depth + 1) for e in v) + "]"
    if isinstance(v, dict):
        parts = []
        seen = set()
        for k in v:
            if not isinstance(k, str):
                raise JcsError("UNSUPPORTED_VALUE", f"member name must be a string, got {type(k).__name__}")
            ks = _serialize_string(k, producer)
            norm = _well_formed(k)
            if norm in seen:
                raise JcsError("DUPLICATE_KEY", f"duplicate member name {norm!r}")
            seen.add(norm)
            parts.append((_utf16_units(norm), ks, v[k]))
        parts.sort(key=lambda p: p[0])  # big-endian code units: byte order == code unit order
        return "{" + ",".join(ks + ":" + _serialize(val, producer, depth + 1) for _, ks, val in parts) + "}"
    raise JcsError("UNSUPPORTED_VALUE", f"type {type(v).__name__} is not JSON")


def jcs_canonicalize(value: Any, producer_rules: bool = True) -> str:
    """Canonical JSON text under ``jcs-rfc8785``. Raises :class:`JcsError`."""
    return _serialize(value, producer_rules)


def jcs_bytes(value: Any, producer_rules: bool = True) -> bytes:
    """UTF-8 bytes of ``jcs_canonicalize(value, producer_rules)``."""
    return jcs_canonicalize(value, producer_rules).encode("utf-8")


_NUM = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_HEX4 = re.compile(r"[0-9a-fA-F]{4}")
_ESC = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def parse_jcs_json(text: str) -> Any:
    """Strict JSON text parser for JCS inputs.

    RFC 8259 grammar; duplicate member names refused (DUPLICATE_KEY) at every
    level after unescaping; escaped surrogate pairs combined and escaped lone
    surrogates preserved (so the serialiser can refuse them); every number is
    a float (the JavaScript Number model). ``"__proto__"`` is ordinary data.
    Nesting deeper than JCS_MAX_DEPTH is refused (DEPTH_EXCEEDED).
    """
    n = len(text)
    i = 0

    def fail(m: str):
        raise JcsError("PARSE_ERROR", f"{m} at offset {i}")

    def ws():
        nonlocal i
        while i < n and text[i] in " \t\n\r":
            i += 1

    def string() -> str:
        nonlocal i
        i += 1
        out = []
        while True:
            if i >= n:
                fail("unterminated string")
            c = text[i]
            i += 1
            if c == '"':
                # Combine escaped surrogate pairs the way a JS string would hold them.
                s = "".join(out)
                try:
                    return _utf16_units(s).decode("utf-16-be", "surrogatepass")
                except UnicodeDecodeError:  # pragma: no cover (surrogatepass round trips)
                    return s
            if c == "\\":
                e = text[i] if i < n else ""
                i += 1
                if e in _ESC:
                    out.append(_ESC[e])
                elif e == "u":
                    h = text[i : i + 4]
                    if not _HEX4.fullmatch(h):
                        fail("invalid \\u escape")
                    out.append(chr(int(h, 16)))
                    i += 4
                else:
                    fail("invalid escape")
            elif ord(c) < 0x20:
                fail("unescaped control character")
            else:
                out.append(c)

    def value(depth: int = 0) -> Any:
        nonlocal i
        ws()
        c = text[i] if i < n else ""
        if c in ("{", "[") and depth + 1 > JCS_MAX_DEPTH:
            _too_deep()
        if c == "{":
            i += 1
            o: dict = {}
            ws()
            if i < n and text[i] == "}":
                i += 1
                return o
            while True:
                ws()
                if i >= n or text[i] != '"':
                    fail("expected member name")
                k = string()
                if k in o:
                    raise JcsError("DUPLICATE_KEY", f"duplicate member name {k!r}")
                ws()
                if i >= n or text[i] != ":":
                    i += 1
                    fail('expected ":"')
                i += 1
                o[k] = value(depth + 1)
                ws()
                if i < n and text[i] == ",":
                    i += 1
                    continue
                if i < n and text[i] == "}":
                    i += 1
                    return o
                fail('expected "," or "}"')
        if c == "[":
            i += 1
            a: list = []
            ws()
            if i < n and text[i] == "]":
                i += 1
                return a
            while True:
                a.append(value(depth + 1))
                ws()
                if i < n and text[i] == ",":
                    i += 1
                    continue
                if i < n and text[i] == "]":
                    i += 1
                    return a
                fail('expected "," or "]"')
        if c == '"':
            return string()
        for lit, val in (("true", True), ("false", False), ("null", None)):
            if text.startswith(lit, i):
                i += len(lit)
                return val
        m = _NUM.match(text, i)
        if not m:
            fail("unexpected token")
        i = m.end()
        return float(m.group(0))

    v = value()
    ws()
    if i != n:
        fail("trailing data")
    return v
