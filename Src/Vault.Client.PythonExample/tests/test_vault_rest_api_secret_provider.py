from __future__ import annotations

from dataclasses import dataclass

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


def test_provider_builds_expected_endpoint_and_returns_secret() -> None:
    session = FakeSession([FakeResponse(200, b"abc")])
    provider = VaultRestApiSecretProvider(
        options=VaultClientOptions(rest_api_base_url="https://localhost/vault", retry_attempts=1),
        session=session,
    )

    secret = provider.get_secret("bench-vault", "bench-secret")
    payload = secret.clone_bytes()

    assert payload == b"abc"
    assert session.calls == ["https://localhost/vault/api/v1/vaults/bench-vault/secrets/bench-secret"]


def test_provider_retries_transient_http_error() -> None:
    session = FakeSession(
        [
            FakeResponse(503, b"temp"),
            FakeResponse(200, b"ok"),
        ],
    )
    provider = VaultRestApiSecretProvider(
        options=VaultClientOptions(rest_api_base_url="https://localhost", retry_attempts=2),
        session=session,
    )

    secret = provider.get_secret("v", "s")
    assert secret.clone_bytes() == b"ok"
    assert len(session.calls) == 2
