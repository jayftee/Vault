"""Vault.RestApi-backed secret provider using Windows integrated authentication."""

from __future__ import annotations

from urllib.parse import quote, urljoin, urlparse

import requests
import urllib3
from requests import Response, Session
from requests_negotiate_sspi import HttpNegotiateAuth

from vault.client.models import VaultClientOptions
from vault.client.secret_value import SelfDestructSecret


class VaultRestApiSecretProvider:
    """Retrieves vault secret bytes from Vault.RestApi."""

    def __init__(self, options: VaultClientOptions, session: Session | None = None) -> None:
        """Initialize provider with client options and optional custom session."""
        self._options = options
        self._session = session or self._create_default_session(options)

    @staticmethod
    def _create_default_session(options: VaultClientOptions) -> Session:
        if not options.verify_ssl:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        session = requests.Session()
        session.auth = HttpNegotiateAuth()
        session.verify = options.verify_ssl
        session.headers.update(
            {
                "Accept": "application/octet-stream",
                "Connection": "keep-alive",
                "User-Agent": "vault-client-python/0.1",
            },
        )
        session.request_timeout = options.timeout_seconds  # type: ignore[attr-defined]
        return session

    def get_secret(self, vault_name: str, secret_name: str) -> SelfDestructSecret:
        """Fetch a secret payload as a best-effort self-destructing container."""
        if not vault_name or not vault_name.strip():
            raise ValueError("vault_name cannot be null or whitespace")

        if not secret_name or not secret_name.strip():
            raise ValueError("secret_name cannot be null or whitespace")

        return self._get_secret_with_retry(vault_name.strip(), secret_name.strip())

    def _get_secret_with_retry(self, vault_name: str, secret_name: str) -> SelfDestructSecret:
        endpoint = self._build_secret_endpoint(vault_name, secret_name)
        timeout_seconds = float(getattr(self._session, "request_timeout", self._options.timeout_seconds))
        max_attempts = max(1, self._options.retry_attempts)

        last_error: Exception | None = None
        for attempt in range(1, max_attempts + 1):
            try:
                response = self._session.get(endpoint, timeout=timeout_seconds)
                self._raise_for_non_success(response)
                return SelfDestructSecret(response.content)
            except (requests.ConnectionError, requests.Timeout, requests.HTTPError) as exc:
                last_error = exc
                if attempt == max_attempts:
                    break

        if last_error is not None:
            raise last_error

        raise RuntimeError("unreachable state while fetching secret")

    @staticmethod
    def _raise_for_non_success(response: Response) -> None:
        if response.ok:
            return

        if response.status_code in {408, 429, 500, 502, 503, 504}:
            raise requests.HTTPError(
                f"Transient Vault.RestApi response {response.status_code}: {response.text}",
                response=response,
            )

        raise RuntimeError(f"Vault.RestApi returned {response.status_code}: {response.text}")

    def _build_secret_endpoint(self, vault_name: str, secret_name: str) -> str:
        parsed = urlparse(self._options.rest_api_base_url)
        if not parsed.scheme or not parsed.netloc:
            raise ValueError("rest_api_base_url must be an absolute URI")

        escaped_vault = quote(vault_name, safe="")
        escaped_secret = quote(secret_name, safe="")
        base = self._options.rest_api_base_url.rstrip("/") + "/"
        path = f"api/v1/vaults/{escaped_vault}/secrets/{escaped_secret}"
        return urljoin(base, path)
