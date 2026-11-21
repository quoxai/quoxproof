"""Artifact verification rule engine (TRUST-LAYER P1 draft section 4) and the
JSON envelope (draft section 5).

A Python port of ward-sdk ``src/verify-artifact.ts``. Every verifier in every
language follows the same rule order, so the first failing rule names the
result and the shared vectors (tests/fixtures/trust/keyset, .../envelope) pass
and fail identically everywhere.

Rule order (vectors README "Rule order"):
 1. alg must be Ed25519, else UNSUPPORTED_ALG.
 2. Claimed time in the strict time profile, else ARTIFACT_INVALID.
 3. No key set: embedded key gives at most INTEGRITY_ONLY; none is UNKNOWN_KEY.
 4. Key set structure (KEYSET_INVALID), signature by a pinned root, seq not below last seen.
 5. Resolve key_id (UNKNOWN_KEY, KEY_ID_MISMATCH); try each re-deriving candidate.
 6. Purpose (KEY_PURPOSE). 7. Embedded key equality (EMBEDDED_KEY_MISMATCH).
 8. Signature (SIGNATURE_INVALID). 9. Time proof (bad proof ignored, TIME_PROOF_INVALID warning).
10. Revocation (KEY_REVOKED unless a proof predates revoked_at: note SIGNED_BEFORE_REVOCATION).
11. Window (KEY_OUTSIDE_WINDOW); retired without proof warns TIME_UNCORROBORATED.
Times are compared at full precision (integer nanoseconds).

Result codes (shared, all languages): VALID, INTEGRITY_ONLY, UNKNOWN_KEY,
KEY_PURPOSE, EMBEDDED_KEY_MISMATCH, KEY_REVOKED, KEY_OUTSIDE_WINDOW,
KEY_ID_MISMATCH, SIGNATURE_INVALID, UNSUPPORTED_ALG, KEYSET_INVALID,
KEYSET_SIGNATURE_INVALID, KEYSET_ROLLBACK, COSE_MALFORMED, COSE_HEADER_INVALID,
CANON_UNKNOWN, CANON_MISMATCH. Note: SIGNED_BEFORE_REVOCATION. Warnings:
TIME_UNCORROBORATED, TIME_PROOF_INVALID.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, List, Mapping, Optional, Sequence

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .jcs import JcsError, jcs_bytes
from .keyset import (
    KeysetError,
    decode_base64url,
    encode_base64url,
    key_id_from_raw_public_key,
    parse_utc_time,
    resolve_key,
    verify_ed25519,
    verify_keyset,
)

__all__ = [
    "MISSING",
    "TrustResult",
    "ArtifactSignature",
    "TrustContext",
    "verify_artifact",
    "sign_json_envelope",
    "verify_json_envelope",
]

RESULT_CODES = (
    "VALID",
    "INTEGRITY_ONLY",
    "UNKNOWN_KEY",
    "KEY_PURPOSE",
    "EMBEDDED_KEY_MISMATCH",
    "KEY_REVOKED",
    "KEY_OUTSIDE_WINDOW",
    "KEY_ID_MISMATCH",
    "SIGNATURE_INVALID",
    "UNSUPPORTED_ALG",
    "KEYSET_INVALID",
    "KEYSET_SIGNATURE_INVALID",
    "KEYSET_ROLLBACK",
    "COSE_MALFORMED",
    "COSE_HEADER_INVALID",
    "CANON_UNKNOWN",
    "CANON_MISMATCH",
)


class _Missing:
    """Marks a field the artifact does not carry (JavaScript ``undefined``),
    distinct from an explicit JSON ``null``."""

    _inst = None

    def __new__(cls):
        if cls._inst is None:
            cls._inst = super().__new__(cls)
        return cls._inst

    def __repr__(self) -> str:
        return "MISSING"

    def __bool__(self) -> bool:
        return False


MISSING: Any = _Missing()


@dataclass
class TrustResult:
    result: str
    notes: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    #: The key set entry the result was decided against, when one was resolved.
    key_id: Optional[str] = None
    detail: Optional[str] = None


@dataclass
class ArtifactSignature:
    alg: str
    key_id: str
    purpose: str
    #: base64url Ed25519 signature.
    sig: str
    signed_bytes: bytes
    #: The time the artifact claims (RFC 3339 UTC). Never trusted for revocation.
    claimed_time: str
    #: base64url raw public key carried inside the artifact, or MISSING.
    embedded_public_key: Any = MISSING
    #: ``test-time-statement-v0`` proof, or MISSING / None.
    time_proof: Any = MISSING


@dataclass
class TrustContext:
    #: Key set document (unverified; verified here) or None when none is available.
    keyset: Any = None
    pinned_roots: Sequence[Mapping[str, Any]] = ()
    last_seen_seq: Optional[int] = None
    trusted_time_authorities: Sequence[Mapping[str, Any]] = ()


def _check_time_proof(proof: Any, signed_bytes: bytes, tsas: Sequence[Mapping[str, Any]]) -> Optional[int]:
    """Verify a ``test-time-statement-v0`` proof; return the corroborated time (epoch ns) or None.

    A trusted time authority signs jcs({digest_alg: "sha-256", digest: hex
    sha256(signed bytes), time}). This is the P1 stand-in for an RFC 3161 TSR
    (P4) or a log inclusion proof (P6).
    """
    if not isinstance(proof, dict):
        return None
    st = proof.get("statement")
    if proof.get("type") != "test-time-statement-v0" or not isinstance(st, (dict, list)):
        return None
    tsa = next(
        (t for t in tsas if isinstance(t, dict) and t.get("alg") == "Ed25519" and t.get("key_id") == proof.get("tsa_key_id")),
        None,
    )
    raw = decode_base64url(tsa.get("public_key")) if tsa is not None else None
    if tsa is None or raw is None or len(raw) != 32 or key_id_from_raw_public_key(raw) != tsa.get("key_id"):
        return None
    if not isinstance(st, dict):
        return None
    if st.get("digest_alg") != "sha-256":
        return None
    if st.get("digest") != hashlib.sha256(signed_bytes).hexdigest():
        return None
    t = parse_utc_time(st.get("time"))
    if t is None:
        return None
    try:
        st_bytes = jcs_bytes(st, producer_rules=False)
    except JcsError:
        return None
    return t if verify_ed25519(raw, st_bytes, proof.get("sig")) else None


def _evaluate_candidate(key: Mapping[str, Any], raw: bytes, a: ArtifactSignature, tsas) -> TrustResult:
    kid = key["key_id"]
    if a.purpose not in key["purposes"]:
        return TrustResult("KEY_PURPOSE", key_id=kid, detail=f"purpose {a.purpose} not in [{', '.join(key['purposes'])}]")
    if a.embedded_public_key is not MISSING:
        emb = decode_base64url(a.embedded_public_key)
        if emb is None or emb != raw:
            return TrustResult("EMBEDDED_KEY_MISMATCH", key_id=kid)
    if not verify_ed25519(raw, a.signed_bytes, a.sig):
        return TrustResult("SIGNATURE_INVALID", key_id=kid)

    warnings: List[str] = []
    notes: List[str] = []
    proven: Optional[int] = None
    if a.time_proof is not MISSING and a.time_proof is not None:
        proven = _check_time_proof(a.time_proof, a.signed_bytes, tsas)
        if proven is None:
            warnings.append("TIME_PROOF_INVALID")

    if key["status"] == "revoked":
        revoked_at = parse_utc_time(key.get("revoked_at"))
        if proven is None or revoked_at is None or not (proven < revoked_at):
            return TrustResult("KEY_REVOKED", warnings=warnings, key_id=kid)
        notes.append("SIGNED_BEFORE_REVOCATION")

    t = proven if proven is not None else parse_utc_time(a.claimed_time)
    nb = parse_utc_time(key["not_before"])
    na = None if key["not_after"] is None else parse_utc_time(key["not_after"])
    if t is None or nb is None or t < nb or (na is not None and t > na):
        return TrustResult("KEY_OUTSIDE_WINDOW", notes=notes, warnings=warnings, key_id=kid)
    if key["status"] == "retired" and proven is None:
        warnings.append("TIME_UNCORROBORATED")
    return TrustResult("VALID", notes=notes, warnings=warnings, key_id=kid)


def verify_artifact(a: ArtifactSignature, ctx: TrustContext) -> TrustResult:
    """Apply the draft section 4 rules to one artifact signature. Never raises on bad input."""
    if a.alg != "Ed25519":
        return TrustResult("UNSUPPORTED_ALG", detail=f"alg {a.alg}")
    if parse_utc_time(a.claimed_time) is None:
        return TrustResult("ARTIFACT_INVALID", detail=f"claimed time {a.claimed_time!r} is not strict RFC 3339 UTC")

    if ctx.keyset is None or ctx.keyset is MISSING:
        if a.embedded_public_key is MISSING:
            return TrustResult("UNKNOWN_KEY", detail="no key set and no embedded key")
        emb = decode_base64url(a.embedded_public_key)
        if emb is None or len(emb) != 32:
            return TrustResult("SIGNATURE_INVALID", detail="malformed embedded key")
        if verify_ed25519(emb, a.signed_bytes, a.sig):
            return TrustResult("INTEGRITY_ONLY", detail="embedded key only: integrity, not identity")
        return TrustResult("SIGNATURE_INVALID")

    try:
        ks = verify_keyset(ctx.keyset, ctx.pinned_roots, ctx.last_seen_seq)
    except KeysetError as e:
        return TrustResult(e.code, detail=str(e))

    status, cands = resolve_key(ks, a.key_id)
    if status != "found":
        return TrustResult(status)
    tsas = list(ctx.trusted_time_authorities or [])
    results = [_evaluate_candidate(k, raw, a, tsas) for k, raw in cands]
    return next((r for r in results if r.result == "VALID"), results[0])


# ---------------------------------------------------------------------------
# JSON envelope (draft section 5): {message, signature: {canon, alg, key_id, sig}}
# ---------------------------------------------------------------------------


def _raw_public_key(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def sign_json_envelope(message: Any, key_id: str, private_key: Ed25519PrivateKey) -> dict:
    """Sign a message as a JSON envelope (jcs-rfc8785 with producer rules)."""
    if key_id_from_raw_public_key(_raw_public_key(private_key)) != key_id:
        raise ValueError("key_id does not match the private key")
    sig = encode_base64url(private_key.sign(jcs_bytes(message)))
    return {"message": message, "signature": {"canon": "jcs-rfc8785", "alg": "Ed25519", "key_id": key_id, "sig": sig}}


def verify_json_envelope(
    env: Any,
    ctx: TrustContext,
    *,
    purpose: str,
    claimed_time: str,
    embedded_public_key: Any = MISSING,
    time_proof: Any = MISSING,
) -> TrustResult:
    """Verify a JSON envelope with the shared rules. Never raises on bad input."""
    s = env.get("signature") if isinstance(env, dict) else None
    if not s or not isinstance(s, (dict, list)):
        return TrustResult("SIGNATURE_INVALID", detail="no signature object")
    if not isinstance(s, dict) or s.get("canon") != "jcs-rfc8785":
        canon = s.get("canon") if isinstance(s, dict) else None
        return TrustResult("CANON_UNKNOWN", detail=f"canon {canon}")
    if "message" not in env:
        return TrustResult("CANON_MISMATCH", detail="UNSUPPORTED_VALUE: message is missing")
    try:
        data = jcs_bytes(env["message"], producer_rules=False)
    except JcsError as e:
        return TrustResult("CANON_MISMATCH", detail=str(e))
    return verify_artifact(
        ArtifactSignature(
            alg=s.get("alg"),
            key_id=s.get("key_id"),
            purpose=purpose,
            sig=s.get("sig"),
            signed_bytes=data,
            claimed_time=claimed_time,
            embedded_public_key=embedded_public_key,
            time_proof=time_proof,
        ),
        ctx,
    )
