# Vault.Client

Vault.Client is a .NET 10 library that reads JSON templates and lazily resolves `vault://` values through Vault.RestApi.

URI format:

- `vault://vault-name/secret-name/type`
- `vault://vault-name/secret-name` (defaults to `string`)

Supported types:

- `string`
- `json`
- `int`
- `float`
- `bool`

The library caches secret payloads as byte arrays and zeroizes buffers on eviction/dispose as a defense-in-depth measure.
