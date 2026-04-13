from __future__ import annotations

import time

import pytest

from vault.client.secret_cache import InMemorySecretCache
from vault.client.secret_value import SelfDestructSecret


def test_secret_cache_returns_self_destruct_secret() -> None:
    cache = InMemorySecretCache()
    cache.set_secret("bench/secret", SelfDestructSecret(b"hello"), ttl_seconds=10)

    found, value = cache.try_get("bench/secret")

    assert found is True
    assert isinstance(value, SelfDestructSecret)

    resolved: str | None = None

    def _consume(view: memoryview) -> None:
        nonlocal resolved
        resolved = view.tobytes().decode("utf-8")

    value.consume_bytes(_consume)
    assert resolved == "hello"


def test_secret_cache_ttl_expiry() -> None:
    cache = InMemorySecretCache()
    cache.set_secret("bench/secret", SelfDestructSecret(b"hello"), ttl_seconds=1)

    time.sleep(1.2)

    found, value = cache.try_get("bench/secret")
    assert found is False
    assert value is None


def test_static_cache() -> None:
    cache = InMemorySecretCache()
    cache.set_static("static:key", 42)

    found, value = cache.try_get("static:key")

    assert found is True
    assert value == 42


def test_cache_key_validation_raises() -> None:
    cache = InMemorySecretCache()

    with pytest.raises(ValueError, match="cache_key cannot be null or whitespace"):
        cache.try_get("   ")

    with pytest.raises(ValueError, match="cache_key cannot be null or whitespace"):
        cache.set_secret("", SelfDestructSecret(b"x"), ttl_seconds=1)

    with pytest.raises(ValueError, match="cache_key cannot be null or whitespace"):
        cache.set_static("", 1)


def test_clear_removes_all_entries() -> None:
    cache = InMemorySecretCache()
    cache.set_static("static:k", "v")
    cache.set_secret("vault/s", SelfDestructSecret(b"hello"), ttl_seconds=10)

    cache.clear()

    found_static, _ = cache.try_get("static:k")
    found_secret, _ = cache.try_get("vault/s")
    assert found_static is False
    assert found_secret is False


def test_setting_secret_overwrites_and_wipes_old_payload() -> None:
    cache = InMemorySecretCache()
    cache.set_secret("vault/s", SelfDestructSecret(b"first"), ttl_seconds=10)
    old_payload = cache._vault_cache["vault/s"].payload

    cache.set_secret("vault/s", SelfDestructSecret(b"second"), ttl_seconds=10)

    assert all(value == 0 for value in old_payload)
