from __future__ import annotations

import pytest

from vault.client.secret_value import SelfDestructSecret


def test_consume_bytes_disposes_secret() -> None:
    secret = SelfDestructSecret(b"hello")
    collected: bytes | None = None

    def _read(view: memoryview) -> None:
        nonlocal collected
        collected = view.tobytes()

    secret.consume_bytes(_read)

    assert collected == b"hello"
    with pytest.raises(RuntimeError):
        secret.clone_bytes()


def test_dispose_is_idempotent() -> None:
    secret = SelfDestructSecret(b"a")
    secret.dispose()
    secret.dispose()

    with pytest.raises(RuntimeError):
        secret.clone_bytes()


def test_context_manager_disposes_secret() -> None:
    secret = SelfDestructSecret(b"abc")

    with secret as value:
        assert value.clone_bytes() == b"abc"

    with pytest.raises(RuntimeError):
        secret.clone_bytes()
