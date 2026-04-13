from __future__ import annotations

import builtins
import importlib

import pytest

from vault.client.secret_value import SelfDestructSecret


class FakeConfig:
    def __init__(self, values: dict[str, object]) -> None:
        self._values = values

    def get_value(self, key: str) -> object:
        return self._values[key]


def test_format_value_consumes_secret() -> None:
    module = importlib.import_module("print_property")

    secret = SelfDestructSecret(b"abc")
    rendered = module.format_value(secret)

    assert rendered == "abc"
    with pytest.raises(RuntimeError):
        secret.clone_bytes()


def test_run_loop_supports_list_then_quit(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    module = importlib.import_module("print_property")
    config = FakeConfig({"a": "1", "b": "2"})
    keys = ["a", "b"]

    values = iter(["list", "quit"])
    monkeypatch.setattr(builtins, "input", lambda: next(values))

    exit_code = module.run_loop(config, keys)

    output = capsys.readouterr().out
    assert exit_code == 0
    assert "a" in output
    assert "b" in output
    assert "Goodbye." in output


def test_run_loop_unknown_property_message(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    module = importlib.import_module("print_property")
    config = FakeConfig({"a": "1"})

    values = iter(["unknown", "quit"])
    monkeypatch.setattr(builtins, "input", lambda: next(values))

    _ = module.run_loop(config, ["a"])

    output = capsys.readouterr().out
    assert "Property 'unknown' does not exist." in output
