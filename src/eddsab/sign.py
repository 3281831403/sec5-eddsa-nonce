"""Deterministic EdDSA-style signatures with an explicit context string.

The construction uses a NIST P-256 group, a deterministic nonce derived from
the private seed, message and context, and a domain-separated challenge that
also binds the context and the full message length.
"""

from __future__ import annotations

import hashlib

_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_SIZE = 32
_POINT_SIZE = 33
_SIG_SIZE = 65
_LEN_SIZE = 4
_MAX_CTX = 255

_SECRET_DOMAIN = b"eddsab-secret"
_NONCE_DOMAIN = b"eddsab-nonce"
_CHALLENGE_DOMAIN = b"eddsab-challenge"

_VERIFY_FAILED = "verification failed"


def _add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2:
        if (y1 + y2) % _P == 0:
            return None
        slope = (3 * x1 * x1 + _A) * pow(2 * y1 % _P, -1, _P) % _P
    else:
        slope = (y2 - y1) * pow((x2 - x1) % _P, -1, _P) % _P
    x3 = (slope * slope - x1 - x2) % _P
    y3 = (slope * (x1 - x3) - y1) % _P
    return (x3, y3)


def _mul(scalar, point):
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        scalar >>= 1
    return result


def _compress(point):
    if point is None:
        raise ValueError("invalid point")
    x, y = point
    return bytes([2 + (y & 1)]) + x.to_bytes(_SIZE, "big")


def _decompress(raw):
    """Decode and validate a compressed point, raising on any defect."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("invalid point")
    raw = bytes(raw)
    if len(raw) != _POINT_SIZE:
        raise ValueError("invalid point")
    prefix = raw[0]
    if prefix not in (2, 3):
        raise ValueError("invalid point")
    x = int.from_bytes(raw[1:], "big")
    if x >= _P:
        raise ValueError("invalid point")
    rhs = (x * x * x + _A * x + _B) % _P
    y = pow(rhs, (_P + 1) // 4, _P)
    if (y * y) % _P != rhs:
        # rhs is not a quadratic residue: no curve point has this x.
        raise ValueError("invalid point")
    if (y & 1) != (prefix & 1):
        y = (_P - y) % _P
    point = (x, y)
    if _mul(_N, point) is not None:
        # Not in the prime-order subgroup (defensive: P-256 has cofactor 1).
        raise ValueError("invalid point")
    return point


def _seed_bytes(sk):
    if not isinstance(sk, (bytes, bytearray)) or len(bytes(sk)) != _SIZE:
        raise ValueError("invalid private key")
    return bytes(sk)


def _message_bytes(msg):
    if not isinstance(msg, (bytes, bytearray)):
        raise ValueError("invalid message")
    return bytes(msg)


def _context_bytes(ctx):
    if not isinstance(ctx, (bytes, bytearray)) or len(bytes(ctx)) > _MAX_CTX:
        raise ValueError("invalid context")
    return bytes(ctx)


def check_ctx(ctx):
    """Return True when the context is bytes no longer than 255 octets."""
    return isinstance(ctx, (bytes, bytearray)) and len(ctx) <= _MAX_CTX


def _secret_scalar(seed):
    digest = hashlib.sha512(_SECRET_DOMAIN + seed).digest()
    return int.from_bytes(digest[:32], "big") % _N


def _public_key(seed):
    return _compress(_mul(_secret_scalar(seed), (_GX, _GY)))


def derive_nonce(sk, msg, ctx):
    """Derive the deterministic nonce for a seed, message and context."""
    seed = _seed_bytes(sk)
    message = _message_bytes(msg)
    context = _context_bytes(ctx)
    body = (
        _NONCE_DOMAIN
        + seed
        + len(context).to_bytes(_LEN_SIZE, "big")
        + context
        + len(message).to_bytes(_LEN_SIZE, "big")
        + message
    )
    return hashlib.sha512(body).digest()[:32]


def _challenge(encoded_r, encoded_pk, message, context):
    body = (
        _CHALLENGE_DOMAIN
        + bytes(encoded_r)
        + bytes(encoded_pk)
        + len(context).to_bytes(_LEN_SIZE, "big")
        + context
        + len(message).to_bytes(_LEN_SIZE, "big")
        + message
    )
    return int.from_bytes(hashlib.sha512(body).digest(), "big") % _N


def sign(sk, msg, ctx):
    """Create a deterministic 65-byte signature."""
    seed = _seed_bytes(sk)
    message = _message_bytes(msg)
    context = _context_bytes(ctx)

    scalar = _secret_scalar(seed)
    public = _public_key(seed)

    # The nonce is always re-derived for this exact (seed, message, context)
    # triple; it is never cached or reused across calls.
    nonce_bytes = derive_nonce(seed, message, context)
    nonce = int.from_bytes(nonce_bytes, "big") % _N
    encoded_r = _compress(_mul(nonce, (_GX, _GY)))

    challenge = _challenge(encoded_r, public, message, context)
    response = (nonce + challenge * scalar) % _N
    return encoded_r + response.to_bytes(_SIZE, "big")


def _verify_core(pk, msg, sig, ctx):
    message = _message_bytes(msg)
    if not isinstance(sig, (bytes, bytearray)):
        raise ValueError(_VERIFY_FAILED)
    if not isinstance(ctx, (bytes, bytearray)) or len(bytes(ctx)) > _MAX_CTX:
        raise ValueError(_VERIFY_FAILED)
    context = bytes(ctx)
    raw = bytes(sig)

    if len(raw) != _SIG_SIZE:
        raise ValueError(_VERIFY_FAILED)

    encoded_r = raw[:_POINT_SIZE]
    response_bytes = raw[_POINT_SIZE:]

    try:
        public_point = _decompress(pk)
        nonce_point = _decompress(encoded_r)
    except ValueError:
        raise ValueError(_VERIFY_FAILED) from None

    response = int.from_bytes(response_bytes, "big")
    # Reject out-of-range responses outright; never reduce modulo the order.
    if not 1 <= response < _N:
        raise ValueError(_VERIFY_FAILED)

    encoded_pk = bytes(pk)
    challenge = _challenge(encoded_r, encoded_pk, message, context)

    left = _mul(response, (_GX, _GY))
    right = _add(nonce_point, _mul(challenge, public_point))
    if left is None or right is None or left != right:
        raise ValueError(_VERIFY_FAILED)
    return True


def verify(pk, msg, sig, ctx):
    """Verify a signature or raise one uniform error."""
    try:
        return _verify_core(pk, msg, sig, ctx)
    except ValueError:
        raise ValueError(_VERIFY_FAILED) from None


def _unpack_item(item):
    if isinstance(item, dict) or hasattr(item, "keys"):
        return item["pk"], item["msg"], item["sig"], item["ctx"]
    pk, msg, sig, ctx = item
    return pk, msg, sig, ctx


def batch_verify(items):
    """Verify independent signatures and return one boolean per item."""
    results = []
    for item in items:
        try:
            pk, msg, sig, ctx = _unpack_item(item)
            # Each item recomputes its own challenge from its own inputs.
            verify(pk, msg, sig, ctx)
            results.append(True)
        except Exception:  # noqa: BLE001 - per-item isolation
            results.append(False)
    return results
