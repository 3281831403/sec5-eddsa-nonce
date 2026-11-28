"""Public contract tests for deterministic EdDSA-style signatures."""

from __future__ import annotations

import pytest

from eddsab import check_ctx, sign, verify

SK = bytes(range(32))
PK = bytes.fromhex(
    "0336cf1531fa0352e033fe45837e2639ce3bbcffd3423367ca06f367e54f905f0e"
)
SIG_EMPTY_CTX = bytes.fromhex(
    "023f638fc27b748a0b6ba3c04f92483185ac44f3fc2bfdea37b09aa9ad1de47507"
    "ef8e9cfb8462ff6168e8bad4d15f36e2d914ac008a3897a1b1287b54c9e69181"
)


def test_context_changes_nonce_point() -> None:
    first = sign(SK, b"transfer 10", b"ctx-1")
    second = sign(SK, b"transfer 10", b"ctx-2")
    assert first[:33] != second[:33]


def test_nonce_changes_between_messages() -> None:
    first = sign(SK, b"first message", b"")
    second = sign(SK, b"second message", b"")
    assert first[:33] != second[:33]


def test_trailing_signature_bytes_are_rejected() -> None:
    with pytest.raises(ValueError):
        verify(PK, b"transfer 10", SIG_EMPTY_CTX + b"\x00", b"")


def test_context_length_is_limited() -> None:
    assert check_ctx(b"x" * 256) is False


def test_private_key_length_is_validated() -> None:
    with pytest.raises(ValueError):
        sign(SK[:31], b"transfer 10", b"ctx-1")