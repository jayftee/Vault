"""In-memory cache for static values and vault-backed secret bytes."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, UTC
from threading import RLock
from typing import Any

from vault.client.secret_value import SelfDestructSecret


@dataclass(slots=True)
class _VaultEntry:
    payload: bytearray
    expires_at: datetime | None


class InMemorySecretCache:
    """Cache that stores vault-backed secrets as mutable buffers with TTL."""

    def __init__(self) -> None:
        """Initialize static and vault-backed cache stores."""
        self._static_cache: dict[str, Any] = {}
        self._vault_cache: dict[str, _VaultEntry] = {}
        self._lock = RLock()

    def try_get(self, cache_key: str) -> tuple[bool, object | None]:
        """Try retrieving a cached value."""
        if not cache_key or not cache_key.strip():
            raise ValueError("cache_key cannot be null or whitespace")

        with self._lock:
            if cache_key in self._static_cache:
                return True, self._static_cache[cache_key]

            entry = self._vault_cache.get(cache_key)
            if entry is None:
                return False, None

            if entry.expires_at is not None and datetime.now(UTC) >= entry.expires_at:
                self._wipe_entry(entry)
                del self._vault_cache[cache_key]
                return False, None

            return True, SelfDestructSecret(entry.payload)

    def set_secret(self, cache_key: str, secret: SelfDestructSecret, ttl_seconds: int | None) -> None:
        """Store vault-backed secret bytes and optional TTL."""
        if not cache_key or not cache_key.strip():
            raise ValueError("cache_key cannot be null or whitespace")

        copied = bytearray(secret.clone_bytes())
        secret.dispose()

        expires_at = None
        if ttl_seconds is not None:
            expires_at = datetime.now(UTC) + timedelta(seconds=ttl_seconds)

        with self._lock:
            existing = self._vault_cache.get(cache_key)
            if existing is not None:
                self._wipe_entry(existing)

            self._vault_cache[cache_key] = _VaultEntry(payload=copied, expires_at=expires_at)

    def set_static(self, cache_key: str, value: object | None) -> None:
        """Store static non-secret value permanently."""
        if not cache_key or not cache_key.strip():
            raise ValueError("cache_key cannot be null or whitespace")

        with self._lock:
            self._static_cache[cache_key] = value

    def clear(self) -> None:
        """Clear all cache entries and wipe vault-backed buffers."""
        with self._lock:
            for entry in self._vault_cache.values():
                self._wipe_entry(entry)

            self._vault_cache.clear()
            self._static_cache.clear()

    @staticmethod
    def _wipe_entry(entry: _VaultEntry) -> None:
        for index in range(len(entry.payload)):
            entry.payload[index] = 0
