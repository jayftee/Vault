# Vault.BenchTest — Specification

## Purpose

`Vault.BenchTest` is a lightweight load test utility for measuring read-path performance of the Vault REST API.

It targets:
- `GET /api/v1/vaults/{vaultName}/secrets/{name}`

It first discovers candidate secrets from:
- `GET /api/v1/vaults/{vaultName}/secrets?limit=500`

---

## Usage

```text
Vault.BenchTest.exe --VaultUrl <url> --VaultName <name> [options]
```

Required:
- `--VaultUrl` (absolute URI)
- `--VaultName`

Optional:
- `--Concurrency` (default `10`, must be positive integer)
- `--Duration` (seconds, default `30`, must be positive integer)

Example:

```text
Vault.BenchTest.exe --VaultUrl https://localhost:5001 --VaultName bench-vault --Concurrency 20 --Duration 60
```

---

## Runtime behavior

1. Parse command-line options.
2. Build `HttpClient` with `UseDefaultCredentials = true` (Windows auth).
3. Discover secrets from the list endpoint (`GET /api/v1/vaults/{vaultName}/secrets?limit=500`). Soft-deleted items (where `isDeleted == true` in the response JSON) are filtered out client-side; only active secrets are used as load-test targets.
4. Spawn N workers (`Concurrency`). Each worker is seeded with `(workerId * 31) + Environment.TickCount` so workers make independent random selections.
5. Each worker randomly selects a secret name and sends a GET request until the duration expires.
6. Record per-request latency (milliseconds) for `2xx` responses.
7. Non-`2xx` HTTP responses and network/transport exceptions (excluding `OperationCanceledException` from duration expiry — that is normal test termination, not an error) are counted as errors.
8. Print summary report with throughput and latency percentiles.

---

## Output metrics

The benchmark prints:
- elapsed seconds
- total requests
- success count and percent
- error count
- requests per second
- latency min, p50, p95, p99, max, average (milliseconds)

---

## Exit codes

- `0`: success
- `1`: parse error, discovery failure/no secrets, or unexpected runtime failure

---

## Operational notes

- Designed for intranet Windows-authenticated environments.
- Assumes test data exists; use `Vault.Command.exe testbench` to create representative benchmark assets.
- Not intended to benchmark write paths or certificate lifecycle operations.

---

## Source

Implementation entrypoint:
- `Src/Vault.BenchTest/Program.cs`

Last updated: 2026-03-15.
