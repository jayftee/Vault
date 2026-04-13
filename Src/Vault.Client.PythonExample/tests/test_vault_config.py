from __future__ import annotations

from pathlib import Path

import pytest

from vault.client.config_manager import VaultConfigManager
from vault.client.models import VaultClientOptions
from vault.client.secret_cache import InMemorySecretCache
from vault.client.secret_value import SelfDestructSecret
from vault.client.vault_config import VaultConfig
from vault.client.vault_uri_parser import VaultUriParser


class FakeProvider:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def get_secret(self, vault_name: str, secret_name: str) -> SelfDestructSecret:
        self.calls.append((vault_name, secret_name))
        return SelfDestructSecret(f"secret:{vault_name}/{secret_name}".encode())


def test_vault_config_lazy_resolve_and_cache() -> None:
    options = VaultClientOptions(
        config_directory=Path("does-not-matter"),
        secret_ttl_seconds=120,
    )
    manager = VaultConfigManager(options)
    manager._provider = FakeProvider()

    config = manager._create_config_for_tests(
        {
            "plain": "value",
            "secret": "vault://bench-vault/bench-secret/string",
        },
    )

    plain = config.get_value("plain")
    secret_one = config.get_value("secret")
    secret_two = config.get_value("secret")

    assert plain == "value"
    assert isinstance(secret_one, SelfDestructSecret)
    assert isinstance(secret_two, SelfDestructSecret)
    assert manager._provider.calls == [("bench-vault", "bench-secret")]


def test_vault_config_missing_key_raises() -> None:
    manager = VaultConfigManager(VaultClientOptions(config_directory=Path("unused")))
    config = manager._create_config_for_tests({"a": 1})

    try:
        config.get_value("missing")
    except KeyError:
        pass
    else:
        raise AssertionError("expected KeyError")


def test_vault_config_blank_key_raises() -> None:
    manager = VaultConfigManager(VaultClientOptions(config_directory=Path("unused")))
    config = manager._create_config_for_tests({"a": 1})

    with pytest.raises(ValueError, match="key cannot be null or whitespace"):
        config.get_value(" ")


def test_vault_config_prefetch_calls_get_value() -> None:
    manager = VaultConfigManager(VaultClientOptions(config_directory=Path("unused")))
    manager._provider = FakeProvider()
    config = manager._create_config_for_tests(
        {
            "a": "vault://bench-vault/one/string",
            "b": "vault://bench-vault/two/string",
        },
    )

    config.prefetch(["a", "b"])

    assert manager._provider.calls == [("bench-vault", "one"), ("bench-vault", "two")]


class NeverHitCache(InMemorySecretCache):
    def set_secret(self, cache_key: str, secret: SelfDestructSecret, ttl_seconds: int | None) -> None:
        del cache_key
        del secret
        del ttl_seconds

    def try_get(self, cache_key: str) -> tuple[bool, object | None]:
        del cache_key
        return False, None


def test_vault_config_returns_fetched_secret_when_cache_second_read_misses() -> None:
    provider = FakeProvider()
    options = VaultClientOptions(secret_ttl_seconds=120)
    config = VaultConfig(
        template_data={"secret": "vault://bench-vault/bench-secret/string"},
        secret_provider=provider,  # type: ignore[arg-type]
        secret_cache=NeverHitCache(),
        parser=VaultUriParser(),
        options=options,
    )

    value = config.get_value("secret")

    assert isinstance(value, SelfDestructSecret)
    assert provider.calls == [("bench-vault", "bench-secret")]
