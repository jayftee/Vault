"""Shared models for the local vault.client package."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(slots=True)
class VaultClientOptions:
    """Client options aligned with Vault.Client defaults."""

    rest_api_base_url: str = "https://localhost"
    retry_attempts: int = 3
    config_directory: Path | None = None
    timeout_seconds: float = 30.0
    secret_ttl_seconds: int = 300
    verify_ssl: bool = True


@dataclass(frozen=True, slots=True)
class VaultReference:
    """Parsed vault URI reference."""

    vault_name: str
    secret_name: str
