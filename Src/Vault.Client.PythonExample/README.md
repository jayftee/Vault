# Vault.Client.PythonExample

A production-ready Python package demonstrating secure client patterns for interacting with Vault.RestApi over HTTPS using Windows integrated authentication and in-memory secret protection.

## Purpose

This package provides a reference implementation for Python applications and services that need to retrieve and cache encrypted secrets from Vault.RestApi. It demonstrates:
- Secure secret transport without materializing sensitive data as Python strings
- In-memory secret caching with TTL and on-demand zeroization
- REST client operation with Windows authentication (Negotiate/NTLM)
- Optional support for `application/octet-stream` format for binary-safe secret retrieval
- Best-practice retry logic for transient failures

## Architecture

### Secret Transport Safety

Unlike JSON-based transports that must convert bytes to string, this client uses a **pinned byte-array container** modeled after `SelfDestructSecret` from the .NET layer. This pattern:

1. **Bypasses string interning:** Secrets remain as byte arrays, never converted to Python `str` objects.
2. **Avoids heap fragmentation:** Raw bytes are not subject to Python's garbage collector's memory layout decisions.
3. **Supports explicit zeroization:** The `SelfDestructSecret` class provides a `dispose()` method that explicitly writes zeros to the underlying buffer before release.
4. **Respects context managers:** Use `with secret:` to ensure cleanup in all code paths.

### Output Formats

The client can retrieve secrets via two formats:

**JSON (default):**
```python
response = vault_config.get_value("db-password")
# Internally: HTTP Accept: application/json
# Returns decoded string value
```

**Binary/Octet-Stream (recommended for sensitive data):**
```python
from vault.client import VaultClientOptions

options = VaultClientOptions(
    rest_api_base_url="https://vault.internal.company.com",
    # Note: if you want octet-stream responses, request them explicitly
    # in your HTTP calls (not automatic from this library yet)
)
```

For high-value secrets (database credentials, cryptographic keys), consider requesting `application/octet-stream` at the HTTP layer to avoid string conversion entirely.

### Authorization & Access Control

Authorization is delegated to Vault.RestApi and evaluated in this order:

1. **Caller SID (primary identity):** If the client's Windows SID (typically a service account) matches a stored Contributor or Reader SID, access is granted.
2. **Group SID membership:** If matching fails, the client's group memberships  are checked against stored SIDs. This enables service accounts to inherit permissions from their security groups.

## Layout

- `src/vault/client/`: Core package
  - `models.py`: VaultClientOptions, VaultReference dataclasses
  - `vault_rest_api_secret_provider.py`: REST client with retry logic
  - `secret_cache.py`: TTL-based in-memory cache with batch zeroization
  - `secret_value.py`: SelfDestructSecret container
  - `vault_config.py`: Template resolver with lazy secret fetching
  - `config_manager.py`: Factory for singleton config instances
  - `__init__.py`: Public API surface
- `src/config/`: Sample JSON templates with vault:// URI references
- `src/print_property.py`: Interactive sample script (mirrors .NET DotNetExample)
- `tests/`: Unit test suite (99% coverage)

## Configuration

```python
from pathlib import Path
from vault.client import VaultClientOptions, VaultConfigManager

# Create a manager with default options
options = VaultClientOptions(
    config_directory=Path("src/config"),
    rest_api_base_url="https://vault.corp.example.com",  # Override default
    timeout_seconds=30.0,
    secret_ttl_seconds=300,
    verify_ssl=True,  # Set False for dev/self-signed certs
    retry_attempts=3,
)

manager = VaultConfigManager(options)
config = manager.get_config("myapp")  # Loads src/config/myapp.json
```

## Usage Example

```python
from contextlib import nullcontext
from vault.client import VaultConfigManager, VaultClientOptions
from pathlib import Path

# Initialize
options = VaultClientOptions(config_directory=Path("config"))
manager = VaultConfigManager(options)
config = manager.get_config("production")

# Retrieve a secret
try:
    password = config.get_value("database/password")
    if isinstance(password, SelfDestructSecret):
        # Explicitly consume and zero the buffer
        with password:
            password.consume_bytes(lambda view: print(view.tobytes().decode()))
    else:
        # Static (non-secret) value
        print(password)
finally:
    # Cache is automatically wiped on shutdown
    pass
```

## Template Format

Secrets are defined in JSON templates with `vault://` URIs:

```json
{
  "database": {
    "host": "prod-db.internal",
    "port": 5432,
    "username": "app_user",
    "password": "vault://prod-secrets/db-password"
  },
  "api_keys": {
    "stripe": "vault://prod-secrets/stripe-api-key"
  }
}
```

On first access, `vault://` URIs are fetched froVault.RestApi, decrypted, cached, and wrapped in `SelfDestructSecret`. Static values (host, port, username) are cached as-is without TTL.

## Testing

Run the full test suite:

```bash
pytest tests/ -v
```

Coverage report:

```bash
pytest tests/ --cov=vault.client --cov-report=html
```

All tests use mocks and fixtures; no live Vault server is required.

## Dependencies

- `requests`: HTTP client
- `requests-negotiate-sspi`: Windows integrated authentication (HttpNegotiateAuth)
- `tenacity`: Retry logic with exponential backoff

## SSL/TLS Notes

By default, `verify_ssl=True` enforces certificate verification. For development with self-signed certificates:

```python
options = VaultClientOptions(verify_ssl=False)  # Development only
```

For production, ensure your CA certificate is installed in Python's `certifi` bundle or point `verify_ssl` to your certificate file path.
