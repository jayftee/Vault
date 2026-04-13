"""Loaded JSON template that lazily resolves vault-backed values."""

from __future__ import annotations

from typing import Any

from vault.client.models import VaultClientOptions
from vault.client.secret_cache import InMemorySecretCache
from vault.client.vault_rest_api_secret_provider import VaultRestApiSecretProvider
from vault.client.vault_uri_parser import VaultUriParser


class VaultConfig:
    """Represents one loaded template and lazy property resolution."""

    def __init__(
        self,
        template_data: dict[str, Any],
        secret_provider: VaultRestApiSecretProvider,
        secret_cache: InMemorySecretCache,
        parser: VaultUriParser,
        options: VaultClientOptions,
    ) -> None:
        """Initialize a template-backed config resolver."""
        self._template_data = template_data
        self._secret_provider = secret_provider
        self._secret_cache = secret_cache
        self._parser = parser
        self._options = options

    def get_value(self, key: str) -> Any:
        """Get one resolved value from the template."""
        if not key or not key.strip():
            raise ValueError("key cannot be null or whitespace")

        if key not in self._template_data:
            raise KeyError(f"Key '{key}' was not found in template")

        raw_value = self._template_data[key]
        if isinstance(raw_value, str) and raw_value.lower().startswith("vault://"):
            reference = self._parser.parse(raw_value)
            cache_key = self._build_secret_cache_key(reference.vault_name, reference.secret_name)

            found, cached = self._secret_cache.try_get(cache_key)
            if found:
                return cached

            secret = self._secret_provider.get_secret(reference.vault_name, reference.secret_name)
            self._secret_cache.set_secret(cache_key, secret, ttl_seconds=self._options.secret_ttl_seconds)

            found, cached = self._secret_cache.try_get(cache_key)
            if found:
                return cached

            return secret

        self._secret_cache.set_static(f"static:{key}", raw_value)
        return raw_value

    def prefetch(self, keys: list[str]) -> None:
        """Warm cache for selected keys."""
        for key in keys:
            _ = self.get_value(key)

    @staticmethod
    def _build_secret_cache_key(vault_name: str, secret_name: str) -> str:
        return f"{vault_name}/{secret_name}"
