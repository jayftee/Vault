from __future__ import annotations

import json
from pathlib import Path

import pytest

from vault.client.config_manager import VaultConfigManager
from vault.client.models import VaultClientOptions


def test_get_config_caches_by_resolved_path(tmp_path: Path) -> None:
    template_path = tmp_path / "sample.json.tmpl"
    template_path.write_text(json.dumps({"a": 1}), encoding="utf-8")

    manager = VaultConfigManager(VaultClientOptions(config_directory=tmp_path))

    first = manager.get_config("sample.json.tmpl")
    second = manager.get_config(str(template_path))

    assert first is second


def test_get_config_raises_for_missing_file(tmp_path: Path) -> None:
    manager = VaultConfigManager(VaultClientOptions(config_directory=tmp_path))

    with pytest.raises(FileNotFoundError):
        manager.get_config("missing.json.tmpl")


def test_load_template_raises_when_root_is_not_object(tmp_path: Path) -> None:
    template_path = tmp_path / "list.json"
    template_path.write_text(json.dumps([1, 2, 3]), encoding="utf-8")

    with pytest.raises(ValueError, match="Template root must be a JSON object"):
        VaultConfigManager._load_template(template_path)


def test_get_config_uses_default_src_config_directory() -> None:
    manager = VaultConfigManager()

    config = manager.get_config("bench-vault.json.tmpl")

    assert config is not None


def test_load_template_raises_for_invalid_json(tmp_path: Path) -> None:
    template_path = tmp_path / "invalid.json"
    template_path.write_text("{not-json", encoding="utf-8")

    with pytest.raises(json.JSONDecodeError):
        VaultConfigManager._load_template(template_path)
