"""NFC decisions pinned to a tested Unicode version (TRUST-LAYER-P9).

:mod:`unicodedata` follows the running Python, so a full NFC decision can
differ between machines. A verifier's verdict must not: NFC is decided fully
only when ``unicodedata.unidata_version`` is in :data:`TESTED_UNIDATA`. On any
other version this falls back to what the Go verifier decides with the
standard library alone (``verifiers/go/wardcanon`` in the ward repo):

- a string made only of U+0000..U+00FF is NFC;
- an ASCII base immediately followed by a combining mark in
  :data:`LATIN1_NFD_PAIRS` is NOT NFC;
- anything else is :data:`UNKNOWN`, which callers refuse as
  NFC_UNVERIFIABLE (never an accept, never NON_NFC).

So two machines either agree or one refuses; they never silently differ.
"""

from __future__ import annotations

import unicodedata

__all__ = [
    "TESTED_UNIDATA",
    "UNIDATA_VERSION",
    "LATIN1_NFD_PAIRS",
    "IS_NFC",
    "NOT_NFC",
    "UNKNOWN",
    "NFC_UNVERIFIABLE",
    "nfc_decidable",
    "check_nfc",
]

#: Unicode versions whose full NFC decisions were run against the shared
#: vectors (Python 3.12 ships 15.0.0).
TESTED_UNIDATA = frozenset({"15.0.0"})

#: The running Unicode data version; a module attribute so tests can inject one.
UNIDATA_VERSION = unicodedata.unidata_version

IS_NFC = "IS_NFC"
NOT_NFC = "NOT_NFC"
UNKNOWN = "UNKNOWN"

#: The refusal code for an undecidable string.
NFC_UNVERIFIABLE = "NFC_UNVERIFIABLE"

#: (ASCII base, combining mark, composed Latin-1 letter) for every Latin-1
#: letter with a canonical decomposition; equal to the Go verifier's
#: Latin1NFDPairs and the vectors' nfc_tables.latin1_nfd_pairs.
LATIN1_NFD_PAIRS = tuple(
    (ord(b), m, c)
    for b, m, c in (
        ("A", 0x300, 0xC0), ("A", 0x301, 0xC1), ("A", 0x302, 0xC2), ("A", 0x303, 0xC3), ("A", 0x308, 0xC4), ("A", 0x30A, 0xC5),
        ("C", 0x327, 0xC7),
        ("E", 0x300, 0xC8), ("E", 0x301, 0xC9), ("E", 0x302, 0xCA), ("E", 0x308, 0xCB),
        ("I", 0x300, 0xCC), ("I", 0x301, 0xCD), ("I", 0x302, 0xCE), ("I", 0x308, 0xCF),
        ("N", 0x303, 0xD1),
        ("O", 0x300, 0xD2), ("O", 0x301, 0xD3), ("O", 0x302, 0xD4), ("O", 0x303, 0xD5), ("O", 0x308, 0xD6),
        ("U", 0x300, 0xD9), ("U", 0x301, 0xDA), ("U", 0x302, 0xDB), ("U", 0x308, 0xDC),
        ("Y", 0x301, 0xDD),
        ("a", 0x300, 0xE0), ("a", 0x301, 0xE1), ("a", 0x302, 0xE2), ("a", 0x303, 0xE3), ("a", 0x308, 0xE4), ("a", 0x30A, 0xE5),
        ("c", 0x327, 0xE7),
        ("e", 0x300, 0xE8), ("e", 0x301, 0xE9), ("e", 0x302, 0xEA), ("e", 0x308, 0xEB),
        ("i", 0x300, 0xEC), ("i", 0x301, 0xED), ("i", 0x302, 0xEE), ("i", 0x308, 0xEF),
        ("n", 0x303, 0xF1),
        ("o", 0x300, 0xF2), ("o", 0x301, 0xF3), ("o", 0x302, 0xF4), ("o", 0x303, 0xF5), ("o", 0x308, 0xF6),
        ("u", 0x300, 0xF9), ("u", 0x301, 0xFA), ("u", 0x302, 0xFB), ("u", 0x308, 0xFC),
        ("y", 0x301, 0xFD), ("y", 0x308, 0xFF),
    )
)

_COMPOSES = frozenset((b, m) for b, m, _ in LATIN1_NFD_PAIRS)


def nfc_decidable() -> bool:
    """True when the running Unicode data version is a tested one."""
    return UNIDATA_VERSION in TESTED_UNIDATA


def check_nfc(s: str) -> str:
    """IS_NFC, NOT_NFC or UNKNOWN for a well-formed string (see the module doc)."""
    if nfc_decidable():
        return IS_NFC if unicodedata.normalize("NFC", s) == s else NOT_NFC
    out = IS_NFC
    prev = None
    for ch in s:
        c = ord(ch)
        if c > 0xFF:
            if prev is not None and (prev, c) in _COMPOSES:
                return NOT_NFC
            out = UNKNOWN
        prev = c
    return out
