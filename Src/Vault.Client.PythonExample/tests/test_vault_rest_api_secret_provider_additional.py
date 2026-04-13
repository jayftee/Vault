from __future__ import annotations

from dataclasses import dataclass

import pytest
import requests

from vault.client.models import VaultClientOptions
from vault.client.vault_rest_api_secret_provider import VaultRestApiSecretProvider


@dataclass
class FakeResponse:
    status_code: int
    body: bytes

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 300

    @property
    def content(self) -> bytes:
        return self.body

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


class FakeSession:
    def __init__(self, responses: list[FakeResponse]) -> None:
        self.responses = responses
        self.calls: list[str] = []
        self.request_timeout = 1.0

    def get(self, url: str, timeout: float) -> FakeResponse:
        del timeout
        self.calls.append(url)
        if not self.responses:
            raise requests.ConnectionError("no response queued")

        return self.responses.pop(0)


class TimeoutSession:
    def __init__(self) -> None:
        self.calls = 0
        self.request_timeout = 1.0

    def get(self, url: str, timeout: float) -> FakeResponse:
        del url
        del timeout
        self.calls += 1
        raise requests.Timeout("timeout")


def test_provider_raises_runtime_for_non_transient_error() -> None:
    session = FakeSession([FakeResponse(403, b"forbidden")])
    provider = VaultRestApiSecretProvider(
        options=VaultClientOptions(rest_api_base_url="https://localhost", retry_attempts=3),
        session=session,
    )

    with pytest.raises(RuntimeError):
        provider.get_secret("vault", "secret")

    assert len(session.calls) == 1


def test_provider_retries_until_exhaustion_for_transient_error() -> None:
    session = FakeSession([FakeResponse(503, b"temp"), FakeResponse(503, b"temp")])
    provider = VaultRestApiSecretProvider(
        options=VaultClientOptions(rest_api_base_url="https://localhost", retry_attempts=2),
        session=session,
    )

    with pytest.raises(requests.HTTPError):
        provider.get_secret("vault", "secret")

    assert len(session.calls) == 2


def test_provider_rejects_invalid_base_url() -> None:
    session = FakeSession([FakeResponse(200, b"ok")])
    provider = VaultRestApiSecretProvider(
        options=VaultClientOptions(rest_api_base_url="localhost", retry_attempts=1),
        session=session,
    )

    with pytest.raises(ValueError, match="rest_api_base_url must be an absolute URI"):
        provider.get_secret("vault", "secret")


def test_provider_validates_arguments() -> None:
    session = FakeSession([FakeResponse(200, b"ok")])
    provider = VaultRestApiSecretProvider(
        options=VaultClientOptions(rest_api_base_url="https://localhost", retry_attempts=1),
        session=session,
    )

    with pytest.raises(ValueError, match="vault_name cannot be null or whitespace"):
        provider.get_secret("", "secret")

    with pytest.raises(ValueError, match="secret_name cannot be null or whitespace"):
        provider.get_secret("vault", "   ")


def test_provider_retries_timeout_then_raises() -> None:
    session = TimeoutSession()
    provider = VaultRestApiSecretProvider(
        options=VaultClientOptions(rest_api_base_url="https://localhost", retry_attempts=2),
        session=session,  # type: ignore[arg-type]
    )

    with pytest.raises(requests.Timeout):
        provider.get_secret("vault", "secret")

    assert session.calls == 2
