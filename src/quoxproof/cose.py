"""COSE_Sign1 envelopes (RFC 9052), Ed25519 only (TRUST-LAYER P1 draft section 5).

A Python port of ward-sdk ``src/cose.ts``, held to the same shared vectors.

Shape: tag 18 [protected bstr, unprotected map, payload bstr, signature bstr]
  protected = {1: -8 (EdDSA), 3: content type, 4: kid (8 raw key_id bytes),
               "canon": "jcs-rfc8785"}
  payload   = the JCS bytes of the message (attached, not detached)
  signed    = Sig_structure ["Signature1", protected, h'', payload]

The verifier accepts alg and kid ONLY from the protected header; an
unprotected alg (1) or kid (4) is COSE_HEADER_INVALID. Verification then runs
the same draft section 4 rules as the JSON envelope (verify_artifact).

A tiny internal CBOR codec (RFC 8949) covers exactly the types these shapes
use: unsigned and negative integers, byte and text strings, arrays, maps,
tags and the simple values false/true/null. Definite lengths only; the
encoder is deterministic (RFC 8949 4.2.1 map key order). Python model:
int, str, bytes, bool, None, list, dict (int or str keys), CborTag.
"""

from __future__ import annotations

import re
import struct
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .jcs import JcsError, jcs_bytes, parse_jcs_json
from .keyset import encode_base64url, key_id_from_raw_public_key
from .verify_artifact import (
    MISSING,
    ArtifactSignature,
    TrustContext,
    TrustResult,
    _raw_public_key,
    verify_artifact,
)

__all__ = ["CborTag", "CborError", "cbor_encode", "cbor_decode", "sign_cose_sign1", "verify_cose_sign1"]

MAX_SAFE_INTEGER = 2**53 - 1


class CborTag:
    def __init__(self, tag: int, value: Any):
        self.tag = tag
        self.value = value

    def __eq__(self, other: object) -> bool:
        return isinstance(other, CborTag) and other.tag == self.tag and other.value == self.value

    def __repr__(self) -> str:
        return f"CborTag({self.tag}, {self.value!r})"


class CborError(ValueError):
    pass


def _head(major: int, n: int) -> bytes:
    if not isinstance(n, int) or n < 0 or n > MAX_SAFE_INTEGER:
        raise ValueError(f"cbor: bad length/value {n}")
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 0x100:
        return bytes([(major << 5) | 24, n])
    if n < 0x10000:
        return bytes([(major << 5) | 25]) + struct.pack(">H", n)
    if n < 0x100000000:
        return bytes([(major << 5) | 26]) + struct.pack(">I", n)
    return bytes([(major << 5) | 27]) + struct.pack(">Q", n)


def cbor_encode(v: Any) -> bytes:
    """Deterministic CBOR encoding (RFC 8949 4.2.1) of the supported value model."""
    if v is False:
        return b"\xf4"
    if v is True:
        return b"\xf5"
    if v is None:
        return b"\xf6"
    if isinstance(v, int):
        if abs(v) > MAX_SAFE_INTEGER:
            raise ValueError("cbor: only safe integers are supported")
        return _head(0, v) if v >= 0 else _head(1, -1 - v)
    if isinstance(v, str):
        b = v.encode("utf-8")
        return _head(3, len(b)) + b
    if isinstance(v, (bytes, bytearray)):
        return _head(2, len(v)) + bytes(v)
    if isinstance(v, (list, tuple)):
        return _head(4, len(v)) + b"".join(cbor_encode(e) for e in v)
    if isinstance(v, dict):
        pairs = sorted((cbor_encode(k), cbor_encode(val)) for k, val in v.items())
        return _head(5, len(v)) + b"".join(k + val for k, val in pairs)
    if isinstance(v, CborTag):
        return _head(6, v.tag) + cbor_encode(v.value)
    raise ValueError("cbor: unsupported value")


def cbor_decode(data: bytes) -> Any:
    """Strict decode of the supported subset. Raises CborError on anything else or trailing bytes."""
    buf = bytes(data)
    i = 0

    def fail(m: str):
        raise CborError(f"cbor: {m} at {i}")

    def need(n: int):
        if i + n > len(buf):
            fail("truncated")

    def arg(info: int) -> int:
        nonlocal i
        if info < 24:
            return info
        if info == 24:
            need(1)
            i += 1
            return buf[i - 1]
        if info == 25:
            need(2)
            i += 2
            return struct.unpack(">H", buf[i - 2 : i])[0]
        if info == 26:
            need(4)
            i += 4
            return struct.unpack(">I", buf[i - 4 : i])[0]
        if info == 27:
            need(8)
            i += 8
            v = struct.unpack(">Q", buf[i - 8 : i])[0]
            if v > MAX_SAFE_INTEGER:
                fail("integer too large")
            return v
        fail("indefinite or reserved length")

    def item(depth: int) -> Any:
        nonlocal i
        if depth > 16:
            fail("nesting too deep")
        need(1)
        ib = buf[i]
        i += 1
        major, info = ib >> 5, ib & 0x1F
        if major == 7:
            if info == 20:
                return False
            if info == 21:
                return True
            if info == 22:
                return None
            fail("unsupported simple/float")
        n = arg(info)
        if major == 0:
            return n
        if major == 1:
            return -1 - n
        if major == 2:
            need(n)
            i += n
            return buf[i - n : i]
        if major == 3:
            need(n)
            i += n
            try:
                # utf-8-sig drops one leading BOM, as the reference's WHATWG
                # TextDecoder (fatal, BOM not ignored) does.
                return buf[i - n : i].decode("utf-8-sig")
            except UnicodeDecodeError:
                fail("invalid UTF-8 text string")
        if major == 4:
            return [item(depth + 1) for _ in range(n)]
        if major == 5:
            m: dict = {}
            for _ in range(n):
                key = item(depth + 1)
                if isinstance(key, bool) or not isinstance(key, (int, str)):
                    fail("map key must be int or text")
                if key in m:
                    fail("duplicate map key")
                m[key] = item(depth + 1)
            return m
        if major == 6:
            return CborTag(n, item(depth + 1))
        fail("unsupported major type")  # pragma: no cover (majors 0..7 all handled)

    v = item(0)
    if i != len(buf):
        fail("trailing bytes")
    return v


# ---------------------------------------------------------------------------
# COSE_Sign1
# ---------------------------------------------------------------------------

COSE_SIGN1_TAG = 18
H_ALG = 1
H_CONTENT_TYPE = 3
H_KID = 4
H_CANON = "canon"
ALG_EDDSA = -8


def _sig_structure(protected: bytes, payload: bytes) -> bytes:
    return cbor_encode(["Signature1", protected, b"", payload])


def sign_cose_sign1(message: Any, *, key_id: str, private_key: Ed25519PrivateKey, content_type: str) -> bytes:
    """Produce a COSE_Sign1 over jcs-rfc8785(message) (producer rules on)."""
    if not isinstance(key_id, str) or not re.fullmatch(r"[0-9a-f]{16}", key_id):
        raise ValueError("key_id must be 16 lowercase hex")
    if key_id_from_raw_public_key(_raw_public_key(private_key)) != key_id:
        raise ValueError("key_id does not match the private key")
    payload = jcs_bytes(message)
    prot = cbor_encode({H_ALG: ALG_EDDSA, H_CONTENT_TYPE: content_type, H_KID: bytes.fromhex(key_id), H_CANON: "jcs-rfc8785"})
    sig = private_key.sign(_sig_structure(prot, payload))
    return cbor_encode(CborTag(COSE_SIGN1_TAG, [prot, {}, payload, sig]))


def _fail(code: str, detail: str) -> TrustResult:
    return TrustResult(code, detail=detail)


def _is_int(v: Any, want: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v == want


def verify_cose_sign1(
    data: bytes,
    ctx: TrustContext,
    *,
    purpose: str,
    claimed_time: str,
    embedded_public_key: Any = MISSING,
    time_proof: Any = MISSING,
) -> TrustResult:
    """Verify a COSE_Sign1 with the shared rules. Never raises on bad input."""
    try:
        outer = cbor_decode(data)
    except CborError as e:
        return _fail("COSE_MALFORMED", str(e))
    if not isinstance(outer, CborTag) or outer.tag != COSE_SIGN1_TAG or not isinstance(outer.value, list) or len(outer.value) != 4:
        return _fail("COSE_MALFORMED", "not a tagged COSE_Sign1 array of four")
    prot_bytes, unprot, payload, signature = outer.value
    if not isinstance(prot_bytes, bytes) or not isinstance(unprot, dict) or not isinstance(payload, bytes) or not isinstance(signature, bytes):
        return _fail("COSE_MALFORMED", "element types")
    try:
        prot = {} if len(prot_bytes) == 0 else cbor_decode(prot_bytes)
    except CborError as e:
        return _fail("COSE_MALFORMED", f"protected header: {e}")
    if not isinstance(prot, dict):
        return _fail("COSE_MALFORMED", "protected header is not a map")

    if not _is_int(prot.get(H_ALG), ALG_EDDSA):
        return _fail("UNSUPPORTED_ALG", f"protected alg {prot.get(H_ALG)}")
    if H_ALG in unprot or H_KID in unprot:
        return _fail("COSE_HEADER_INVALID", "alg/kid in the unprotected header")
    kid = prot.get(H_KID)
    if not isinstance(kid, bytes) or len(kid) != 8:
        return _fail("COSE_HEADER_INVALID", "protected kid (8 bytes) required")
    if prot.get(H_CANON) != "jcs-rfc8785":
        return _fail("CANON_UNKNOWN", f"canon {prot.get(H_CANON)}")

    try:
        text = payload.decode("utf-8-sig")
        if jcs_bytes(parse_jcs_json(text), producer_rules=False) != payload:
            return _fail("CANON_MISMATCH", "payload is not its own JCS form")
    except (JcsError, UnicodeDecodeError) as e:
        return _fail("CANON_MISMATCH", str(e))

    return verify_artifact(
        ArtifactSignature(
            alg="Ed25519",
            key_id=kid.hex(),
            purpose=purpose,
            sig=encode_base64url(signature),
            signed_bytes=_sig_structure(prot_bytes, payload),
            claimed_time=claimed_time,
            embedded_public_key=embedded_public_key,
            time_proof=time_proof,
        ),
        ctx,
    )
