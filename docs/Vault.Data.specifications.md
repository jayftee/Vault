# Vault.Data — Reverse-Engineered Specification

## 1. Purpose

`Vault.Data` is the persistence layer for Vault domain data using SQL Server + Dapper.

It provides repository abstractions and implementations for:
- vaults,
- vault keys,
- secrets,
- audit logs,
- connection creation.

---

## 2. Architectural Role

This project isolates storage concerns from business and API layers.

Key characteristics:
- SQL text is explicit in repositories.
- Data models are mapped via Dapper.
- Repositories are injected through interfaces.
- No business authorization or crypto policy decisions are made here.

---

## 3. Composition and Registration

`AddVaultData(IConfiguration)`:
- reads connection string `ConnectionStrings:VaultDatabase`,
- validates that the connection string is not null/empty (throws `ArgumentException` on startup if missing),
- registers:
  - `ISqlConnectionFactory` → `SqlConnectionFactory` (singleton)
  - `IDbSession` → `SqlDbSession` (scoped) — unit-of-work session owning a single connection + optional transaction
  - `ISecretRepository` → `SecretRepository` (scoped)
  - `IVaultRepository` → `VaultRepository` (scoped)
  - `IVaultKeyRepository` → `VaultKeyRepository` (scoped)
  - `IAuditLogRepository` → `AuditLogRepository` (scoped)

Missing connection string causes startup failure by design.

---

## 4. Repository Contracts (Behavioral Summary)

### `IDbSession` / `SqlDbSession`
Unit-of-work scoped per request. Provides:
- `Connection` — lazily opened `IDbConnection`.
- `Transaction` — the active `IDbTransaction` or `null`.
- `BeginTransactionAsync`, `CommitAsync`, `RollbackAsync`.

Repositories that participate in a request transaction inject `IDbSession`; `SqlTransactionCoordinator` (Vault.Core) calls `BeginTransactionAsync`/`CommitAsync`/`RollbackAsync` around the CQRS pipeline.

### `IVaultRepository` / `VaultRepository`
- `CreateAsync(vault)` — insert new vault row.
- `GetByNameAsync(vaultName)` — fetch by human-readable name (returns `null` when not found).
- `ListAsync()` — returns all vault rows (including deleted; filtering is caller responsibility).
- `UpdateAsync(vault)` — update mutable fields (`VaultUsage`, `ContributorSid`, modification metadata).
- `DeleteByIdAsync(vaultId)` — permanent hard-delete of the vault row (used by CLI `delete` after cascade-deleting secrets and keys).

> Note: there is no soft-delete method on `IVaultRepository`. The `IsDeleted` flag on the `Vault` model is set via `UpdateAsync` by the calling service.

### `IVaultKeyRepository` / `VaultKeyRepository`
- `CreateAsync(key)` — insert new vault key record.
- `DeleteInactiveByVaultIdAsync(vaultId)` — hard-delete all inactive (non-active) keys for a vault (CLI `purge`).
- `DeleteByVaultIdAsync(vaultId)` — hard-delete all keys for a vault regardless of active status (CLI `delete`).

### `ISecretRepository` / `SecretRepository`

All read/write operations use consolidated single-query context projections to avoid multi-round-trip patterns.

**Read queries (return typed projection or null):**
- `GetSecretReadContextAsync(vaultName, secretName)` — INNER JOINs Vault + active VaultKey + Secret in one query; returns `SecretReadContext` with everything needed to authorize and decrypt. Returns `null` when vault, active key, or secret is absent.
- `GetSecretWriteContextAsync(vaultName, secretName)` — JOINs Vault + active VaultKey with a LEFT JOIN on Secret. Returns `SecretWriteContext`; `SecretId` is `null` on the create path (secret absent), non-null on the update/conflict path.
- `GetSecretMutateContextAsync(vaultName, secretName, findDeleted)` — JOINs Vault + Secret only (no key needed for delete/restore). Returns `SecretMutateContext`; `SecretId` is `null` when the vault exists but the secret does not.
- `ListByVaultNameAsync(vaultName, showDeleted, nameFilter)` — JOINs Vault + Secret; filtering and name-contains search pushed into SQL. Returns `IReadOnlyList<SecretListProjection>` (empty list on vault-not-found).

**Write operations (return OUTPUT-clause result):**
- `CreateAndReturnAsync(secret)` — INSERT with OUTPUT clause; returns `SecretWriteResult` (server-generated `Version`, `CreatedAt`, `ModifiedAt` — no post-insert re-fetch).
- `UpdateAndReturnAsync(secretId, ciphertext, nonce, encryptedDek, readerSid, modifiedBy, modifiedAt)` — UPDATE with OUTPUT clause; returns `SecretWriteResult`.
- `RestoreAndReturnAsync(secretId, modifiedBy, modifiedAt)` — clears `IsDeleted`, sets modification metadata via OUTPUT clause; returns `SecretWriteResult`.

### `IAuditLogRepository` / `AuditLogRepository`
- `InsertAsync(auditLog)` — append-only insert; no reads or updates.

---

## 5. Logical Data Model (Inferred)

Primary tables observed in SQL:
- `dbo.Vault`
- `dbo.VaultKey`
- `dbo.Secret`
- `dbo.AuditLog`

Core relationships (inferred):
- one vault has many vault keys,
- one vault has many secrets,
- audit rows reference vault/secret names and operation metadata.

### Mermaid: Data Relationship View

```mermaid
erDiagram
    Vault ||--o{ VaultKey : has
    Vault ||--o{ Secret : contains
    Vault ||--o{ AuditLog : referenced_by
    Secret ||--o{ AuditLog : referenced_by

    Vault {
      guid VaultId
      string VaultName
      string VaultUsage
      string OwnerSid
      string ContributorSid
      bool IsDeleted
      datetime CreatedAt
      datetime ModifiedAt
    }

    VaultKey {
      guid VaultKeyId
      guid VaultId
      string Thumbprint
      guid BindingId
      int KeyVersion
      bool IsActive
      datetime CreatedAt
      datetime ModifiedAt
    }

    Secret {
      guid SecretId
      guid VaultId
      string SecretName
      bytes Ciphertext
      bytes Nonce
      bytes EncryptedDek
      string ReaderSid
      bool IsDeleted
      bytes Version
      datetime CreatedAt
      datetime ModifiedAt
    }

    AuditLog {
      string CorrelationId
      string VaultName
      string SecretName
      string Operation
      string IPAddress
      bool Success
      string Details
      string PerformedBy
      datetime PerformedAt
    }
```

---

## 5.1 Projection Models

The data layer exposes strongly-typed flat projections instead of raw entity objects for cross-table queries. This avoids multi-round-trip lookups and prevents callers from accidentally bypassing authorization SID fields.

| Model | Returned by | Contents |
|---|---|---|
| `SecretReadContext` | `GetSecretReadContextAsync` | Vault SIDs, active key thumbprint + binding ID, secret crypto fields, version, timestamps |
| `SecretWriteContext` | `GetSecretWriteContextAsync` | Vault SIDs, active key thumbprint + binding ID, optional existing secret crypto fields and version |
| `SecretMutateContext` | `GetSecretMutateContextAsync` | Vault SIDs, optional secret ID + version + IsDeleted + ModifiedAt (no key join) |
| `SecretListProjection` | `ListByVaultNameAsync` | Vault SIDs, secret name, reader SID, timestamps, IsDeleted; no crypto fields |
| `SecretWriteResult` | `CreateAndReturnAsync`, `UpdateAndReturnAsync`, `RestoreAndReturnAsync` | Server-generated `Version`, `CreatedAt`, `ModifiedAt` from SQL OUTPUT clause |

---

## 6. Concurrency and Soft Deletion

### Concurrency
- Secret reads include a `Version` field (row version bytes).
- Business layer uses this version to generate/verify ETag.
- Repositories currently update by `SecretId` and rely on business pre-check for optimistic concurrency.

### Soft Deletion
- Vault and Secret tables contain `IsDeleted`.
- Standard list queries are scoped to non-deleted rows.
- Dedicated soft-delete methods flip deletion flags and set modification metadata.

---

## 7. SQL and Access Characteristics

- Dapper parameterized queries are used (reduces SQL injection risk).
- One connection created per repository operation.
- Logging at debug level emits operation context (without plaintext secret value exposure in this project code).

---

## 8. Sequence Example — Create Secret Persistence Path

```mermaid
sequenceDiagram
    participant B as Business Handler
    participant SR as SecretRepository
    participant CF as SqlConnectionFactory
    participant DB as SQL Server

    B->>SR: CreateAsync(secret)
    SR->>CF: CreateConnection()
    CF-->>SR: SqlConnection
    SR->>DB: INSERT dbo.Secret (...)
    DB-->>SR: rows affected
    SR-->>B: completed
```

---

## 9. Non-Functional Considerations

- Connection resilience/pooling behavior depends on SQL client defaults and external DB configuration.
- Transaction boundaries are currently coordinated at higher layer (`Vault.Core` pipeline), not per repository method.
- Repository APIs are async for scalable I/O usage under service workloads.

---

## 10. Evolution Areas

- Add explicit repository methods for purge/hard-delete secret workflows if business expands lifecycle coverage.
- Optional future: include DB-side optimistic concurrency checks in update SQL predicates for stronger defense-in-depth.
- Optional future: richer query projections and pagination pushed down into SQL for very large vaults.
