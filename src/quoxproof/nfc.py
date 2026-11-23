"""NFC decisions that never depend on the machine (TRUST-LAYER-P9).

:mod:`unicodedata` follows the running Python, so its Unicode version differs
between machines. Unicode's Normalization Stability policy (UAX #15, the
Unicode Character Encoding Stability Policy) makes that safe for ASSIGNED
characters: if every code point of a string is assigned in a Unicode version,
the string's NFC status is the same in every later version. A verdict can only
differ for a code point the local data does not know.

So: when every code point is assigned in the local data, NFC is decided with
:mod:`unicodedata`; when any code point is unassigned locally (General_Category
Cn, noncharacters excepted), the answer is :data:`UNKNOWN`, which verifiers
refuse as NFC_UNVERIFIABLE and writers refuse to write (never an accept, never
NON_NFC). Two machines either agree or one refuses; they never silently differ.

Noncharacters (U+FDD0..U+FDEF and every U+xxFFFE / U+xxFFFF) are Cn forever by
the same policy, with no decomposition and combining class 0, so they are
decided like assigned code points.
"""

from __future__ import annotations

import unicodedata

__all__ = [
    "UNIDATA_VERSION",
    "IS_NFC",
    "NOT_NFC",
    "UNKNOWN",
    "NFC_UNVERIFIABLE",
    "is_noncharacter",
    "is_unassigned",
    "first_unassigned",
    "check_nfc",
    "unverifiable_message",
]

#: The running Unicode data version, reported in refusals for traceability.
#: It does not change any decision.
UNIDATA_VERSION = unicodedata.unidata_version

IS_NFC = "IS_NFC"
NOT_NFC = "NOT_NFC"
UNKNOWN = "UNKNOWN"

#: The refusal code for a string whose NFC cannot be decided here.
NFC_UNVERIFIABLE = "NFC_UNVERIFIABLE"


def is_noncharacter(c: int) -> bool:
    """True for the 66 permanent noncharacters."""
    return 0xFDD0 <= c <= 0xFDEF or (c & 0xFFFE) == 0xFFFE


def is_unassigned(c: int) -> bool:
    """True when code point ``c`` is unassigned in the local data (Cn, not a noncharacter)."""
    return c > 0xFF and unicodedata.category(chr(c)) == "Cn" and not is_noncharacter(c)


def first_unassigned(s: str):
    """The first code point of ``s`` unassigned in the local data, or None."""
    for ch in s:
        if is_unassigned(ord(ch)):
            return ord(ch)
    return None


def check_nfc(s: str) -> str:
    """IS_NFC, NOT_NFC or UNKNOWN for a well-formed string (see the module doc)."""
    if first_unassigned(s) is not None:
        return UNKNOWN
    return IS_NFC if unicodedata.normalize("NFC", s) == s else NOT_NFC


def unverifiable_message(s: str) -> str:
    """A refusal message naming the unassigned code point and the local version."""
    c = first_unassigned(s)
    return f"U+{c:04X} is unassigned in this Unicode data ({UNIDATA_VERSION}); NFC cannot be decided, refused, not accepted"
