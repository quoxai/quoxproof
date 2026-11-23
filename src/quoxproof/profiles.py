"""Canonical profile dispatch (TRUST-LAYER P1 draft section 1).

Every signed or hashed artifact names the profile it was produced under;
verifiers dispatch on that name and never guess. Mirrors ward-sdk
``src/profiles.ts``.

- ``jcs-rfc8785``: RFC 8785 (quoxproof.jcs), current for new signed messages.
- ``ward-canon-1``: strict WARD-CANON-1 (quoxproof.wardcanon): integers only,
  NFC refused not repaired, depth 128. NOT quoxproof.canonical, which is the
  receipt canonical form (it also serialises finite non-integers).
- ``ward-pipe-v0.1``: the frozen v0.1 WARD pipe chain hash. Refused here: it is
  a chain-hash preimage, not a JSON canonicaliser; quoxproof.chain
  (ward_chain_hash_v0_1, verify_ward_chain) implements it.
- ``quox-sortkeys-v1``: frozen VOLT/report canonicaliser. STUB: not
  implemented in quoxproof; dispatch refuses with ProfileNotImplementedError.
"""

from __future__ import annotations

from typing import Any

from .jcs import jcs_canonicalize
from .wardcanon import ward_canonicalize

__all__ = ["CANON_PROFILES", "is_canon_profile_id", "ProfileNotImplementedError", "canonicalize_for_profile"]

CANON_PROFILES = ("ward-pipe-v0.1", "ward-canon-1", "quox-sortkeys-v1", "jcs-rfc8785")


def is_canon_profile_id(s: Any) -> bool:
    return isinstance(s, str) and s in CANON_PROFILES


class ProfileNotImplementedError(NotImplementedError):
    def __init__(self, profile: str, message: str):
        super().__init__(message)
        self.profile = profile


def canonicalize_for_profile(profile: str, value: Any, producer_rules: bool = True) -> str:
    """Canonical JSON text of ``value`` under a named profile."""
    if profile == "jcs-rfc8785":
        return jcs_canonicalize(value, producer_rules=producer_rules)
    if profile == "ward-canon-1":
        return ward_canonicalize(value)
    if profile == "quox-sortkeys-v1":
        raise ProfileNotImplementedError(
            profile,
            "quox-sortkeys-v1 is frozen verify-only and not yet implemented in quoxproof "
            "(vectors: canon/legacy/quox-sortkeys-v1.json)",
        )
    if profile == "ward-pipe-v0.1":
        raise ProfileNotImplementedError(
            profile,
            "ward-pipe-v0.1 is a chain-hash preimage, not a JSON canonicaliser; "
            "use quoxproof.chain.ward_chain_hash_v0_1",
        )
    raise ProfileNotImplementedError(str(profile), f"unknown canon profile {profile!r}")
