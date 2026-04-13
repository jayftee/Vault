"""Vault URI parser for URIs in the form vault://vault-name/secret-name[/type]."""

from __future__ import annotations

from vault.client.models import VaultReference


class VaultUriParser:
    """Parses vault URIs and returns vault/secret references."""

    _PREFIX = "vault://"
    _MIN_PARTS = 2
    _MAX_PARTS = 3

    def parse(self, vault_uri: str) -> VaultReference:
        """Parse a vault URI.

        The optional type segment is accepted for documentation purposes only and ignored.
        """
        if not vault_uri or not vault_uri.strip():
            raise ValueError("vault_uri cannot be null or whitespace")

        normalized = vault_uri.strip()
        if not normalized.lower().startswith(self._PREFIX):
            raise ValueError("vault URI must start with 'vault://'")

        content = normalized[len(self._PREFIX) :]
        parts = [part.strip() for part in content.split("/") if part.strip()]

        if len(parts) < self._MIN_PARTS or len(parts) > self._MAX_PARTS:
            raise ValueError(
                f"invalid vault URI format: '{vault_uri}'. Expected vault://vault-name/secret-name[/type].",
            )

        vault_name, secret_name = parts[0], parts[1]
        if not vault_name or not secret_name:
            raise ValueError(f"invalid vault URI format: '{vault_uri}'. Vault and secret names are required.")

        return VaultReference(vault_name=vault_name, secret_name=secret_name)
