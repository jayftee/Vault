"""Configuration manager for local JSON templates with lazy vault resolution."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from vault.client.models import VaultClientOptions
from vault.client.secret_cache import InMemorySecretCache
from vault.client.vault_config import VaultConfig
from vault.client.vault_rest_api_secret_provider import VaultRestApiSecretProvider
from vault.client.vault_uri_parser import VaultUriParser


class VaultConfigManager:
    """Factory and cache for VaultConfig instances."""

    def __init__(self, options: VaultClientOptions | None = None) -> None:
        """Initialize manager dependencies and config cache."""
        self._options = options or VaultClientOptions()
        self._parser = VaultUriParser()
        self._secret_cache = InMemorySecretCache()
        self._provider = VaultRestApiSecretProvider(self._options)
        self._configs: dict[Path, VaultConfig] = {}

    def get_config(self, config_name: str) -> VaultConfig:
        """Get or load a template by file name or full path."""
        template_path = self._resolve_template_path(config_name)
        cached = self._configs.get(template_path)
        if cached is not None:
            return cached

        template_data = self._load_template(template_path)
        config = self._create_config_for_tests(template_data)

        self._configs[template_path] = config
        return config

    def _create_config_for_tests(self, template_data: dict[str, Any]) -> VaultConfig:
        return VaultConfig(
            template_data=template_data,
            secret_provider=self._provider,
            secret_cache=self._secret_cache,
            parser=self._parser,
            options=self._options,
        )

    def _resolve_template_path(self, config_name: str) -> Path:
        candidate = Path(config_name)
        if candidate.is_file():
            return candidate.resolve()

        config_dir = self._options.config_directory
        if config_dir is None:
            config_dir = Path(__file__).resolve().parents[2] / "config"

        path = (config_dir / config_name).resolve()
        if not path.is_file():
            raise FileNotFoundError(f"Template file not found: {path}")

        return path

    @staticmethod
    def _load_template(template_path: Path) -> dict[str, Any]:
        with template_path.open("r", encoding="utf-8") as stream:
            loaded = json.load(stream)

        if not isinstance(loaded, dict):
            raise ValueError("Template root must be a JSON object")

        return loaded
