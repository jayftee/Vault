# Vault.Core — Reverse-Engineered Specification

## 1. Purpose

`Vault.Core` is the application/business orchestration layer for secret lifecycle operations:
- list secrets,
- read secret value,
- create secret,
- update/rotate secret,
- soft-delete secret,
- restore secret.

This project centralizes authorization decisions, optimistic concurrency checks (ETag/version), encryption/decryption orchestration, and request-scoped auditing/transaction behavior via CQRS pipelines.

---

## 2. Scope and Boundaries

### In Scope
- Business contracts used by API and CLI/application callers.
- CQRS command/query handlers for secret workflows.
- Policy enforcement (owner/contributor/reader access).
- Secret cryptography abstraction over `Vault.Crypto`.
- Reader group resolution to Windows SID.
- ETag generation/matching for concurrency.
- Pipeline-level validation/logging/transaction/audit concerns.

### Out of Scope
- Direct HTTP transport concerns (handled by `Vault.RestApi`).
- SQL implementation details (handled by `Vault.Data`).
- Primitive certificate/key cryptography internals (handled by `Vault.Crypto`).

---

## 3. Public Contract

Primary business entrypoint:
- `ISecretsService`
  - `ListSecretsAsync`
  - `GetSecretAsync`
  - `CreateSecretAsync`
  - `UpdateSecretAsync`
  - `DeleteSecretAsync`
  - `RestoreSecretAsync`

Result envelope:
- `BusinessResult<T>` with:
  - `IsSuccess`
  - success `Value`
  - failure `ErrorInfo` (`BusinessError` record with `Code`, `Message`, `StatusCode`, `Details?`)
  - convenience properties: `Error` (→ `Message`), `Details`, `StatusCode`
  - each failure carries a machine-readable `Code` (e.g. `vault.not_found`, `secret.duplicate`) consumable by callers for programmatic error handling

Request context:
- `RequestContext`
  - caller identity
  - caller SID
  - group SIDs
  - correlation id
  - client IP
  - API/client version

---

## 4. High-Level Architecture

`SecretsApplicationService` is a facade that converts method calls into CQRS messages and dispatches via:
- `ICommandBus`
- `IQueryBus`

Handlers execute use-case logic with dependencies from:
- `Vault.Data` repositories,
- authorization and identity services,
- crypto adapter,
- concurrency service,
- clock abstraction.

### Mermaid: Business Layer Structure

```mermaid
classDiagram
    class ISecretsService {
      +ListSecretsAsync(...)
      +GetSecretAsync(...)
      +CreateSecretAsync(...)
      +UpdateSecretAsync(...)
      +DeleteSecretAsync(...)
      +RestoreSecretAsync(...)
    }

    class SecretsApplicationService
    class ICommandBus
    class IQueryBus

    class CreateSecretCommandHandler
    class UpdateSecretCommandHandler
    class SoftDeleteSecretCommandHandler
    class RestoreSecretCommandHandler
    class ReadSecretQueryHandler
    class ListSecretsQueryHandler

    class IAuthorizationService
    class IReaderGroupResolver
    class ISecretCryptoService
    class IConcurrencyService
    class IClock

    class IVaultRepository
    class ISecretRepository
    class IVaultKeyRepository

    ISecretsService <|.. SecretsApplicationService
    SecretsApplicationService --> ICommandBus
    SecretsApplicationService --> IQueryBus

    ICommandBus --> CreateSecretCommandHandler
    ICommandBus --> UpdateSecretCommandHandler
    ICommandBus --> SoftDeleteSecretCommandHandler
    ICommandBus --> RestoreSecretCommandHandler
    IQueryBus --> ReadSecretQueryHandler
    IQueryBus --> ListSecretsQueryHandler

    CreateSecretCommandHandler --> IVaultRepository
    CreateSecretCommandHandler --> ISecretRepository
    CreateSecretCommandHandler --> IVaultKeyRepository
    CreateSecretCommandHandler --> IAuthorizationService
    CreateSecretCommandHandler --> IReaderGroupResolver
    CreateSecretCommandHandler --> ISecretCryptoService
    CreateSecretCommandHandler --> IConcurrencyService
    CreateSecretCommandHandler --> IClock

    UpdateSecretCommandHandler --> ISecretCryptoService
    UpdateSecretCommandHandler --> IConcurrencyService
    ReadSecretQueryHandler --> ISecretCryptoService
    ReadSecretQueryHandler --> IAuthorizationService
```

---

## 5. Business Rules (Current Implemented Behavior)

### 5.1 Authorization Model

`AuthorizationService` enforces a two-gate model. The REST API recognizes two entitlements:

- **Contributor SID**: Grants full read, write, delete, and restore access to all secrets in the vault. Both `CanReadSecret` and `CanManageSecret` return `true` when the caller matches this SID.
- **Reader SID** (per-secret): Grants read-only access to a single named secret. `CanReadSecret` returns `true`; `CanManageSecret` always returns `false` for reader-only callers.

The Owner SID is deliberately absent from both methods. Vault ownership is a CLI responsibility — creating a vault, rotating its encryption certificate, purging soft-deleted secrets. The REST API has no reason to know who owns a vault; it only needs to know who is permitted to read or write secrets within it. A caller who holds only the Owner role has no matching SID in either gate and receives `false`, identical to any unauthorized caller.

**SID Evaluation Order (both gates):**
1. Evaluate the caller's primary SID (`CallerSid`) for an exact case-insensitive match against the stored SID.
2. If no primary match, iterate the caller's group SIDs (`CallerGroupSids`).

This means either a user SID or a group SID can be stored as the Contributor or Reader SID and will resolve correctly through the same lookup path. A single stored SID therefore grants access to one named individual or to every member of a security group with no change to the authorization logic.

### 5.2 Secret Transport: SelfDestructSecret

All secret values returned by `GetSecretAsync` and related query handlers are wrapped in a `SelfDestructSecret` object (defined in `Vault.Common.Security.SelfDestructSecret`). This is the **single, unified transport mechanism** for secret values across all application layers, including REST API handlers and clients.

**SelfDestructSecret** is a pinned, unmanaged byte buffer that:
- **Prevents CLR string allocation:** Secret bytes remain in an unmanaged pinned buffer, never converted to a managed `string`.
- **Immediate zeroization:** The buffer is explicitly zeroed immediately after the secret value is consumed (JSON serialization, binary writing to HTTP pipe, etc.).
- **GC resilience:** Because bytes never touch the managed heap, they are not subject to heap fragmentation, string interning, or GC delays that could leave copies in memory.
- **Orphan-safety:** A finalizer provides best-effort zeroization if `Dispose()` is forgotten, though explicit disposal is always preferred.

**Usage pattern:**
```csharp
var response = await secretsService.GetSecretAsync(vaultName, name, context, cancellationToken);
using (var secretDisposable = response.Value)
{
    // secretDisposable.PlaintextValue is a SelfDestructSecret
    secretDisposable.PlaintextValue.ConsumeBytes(viewCallback);
    // Buffer is zeroed immediately on callback return
}
// SecretDisposableResponse.Dispose() is called (double-safety)
```

**REST API output formats both use SelfDestructSecret:**
- **JSON**: `SecretJsonResult` calls `ConsumeBytes` with a `Utf8JsonWriter` callback. Bytes are written directly to the response pipe and never materialized as a CLR `string`.
- **Octet-stream**: `SecretOctetStreamResult` calls `ConsumeBytes` with a response-pipe writer. Raw bytes go directly to the client; buffer is zeroed immediately.

**Clients must replicate this pattern:** Any client library consuming decrypted secrets from Vault's REST API (or from the `Vault.Core` layer in cross-process scenarios) must use similar pinned-buffer transports. The Python client library (`Vault.Client` for Python) mirrors this design.

### 5.3 Secret List Rules
- Vault must exist, else 404.
- `showDeleted` controls inclusion of soft-deleted rows.
- Optional `nameFilter` is case-insensitive contains matching.
- Contributors see full filtered list.
- Non-contributors only see items they can read.
- Paging: ordered by created date then name; uses `offset` + `limit`.

### 5.4 Secret Read Rules
- Vault and secret must exist and secret must not be deleted.
- Caller must pass read authorization rule.
- Active vault key is required.
- Decrypt value using active key + stored encrypted DEK/nonce/ciphertext.
- Response includes weak ETag from secret `Version`.
    - The decrypted value is returned as `SecretDisposableResponse` wrapping a `SelfDestructSecret` pinned buffer; the buffer is zeroed immediately after the caller consumes the bytes, and a finaliser provides orphan-safety if the caller forgets to dispose.

### 5.5 Secret Create Rules
- Vault must exist.
- Caller must be contributor-authorized (`CanManageSecret`).
- Secret name must be unique within vault.
- Reader group is resolved to SID (defaults to contributor SID if empty resolution).
- Active vault key required.
- Secret value encrypted prior to persistence.
- Record is created with audit metadata and returned with ETag.

### 5.6 Secret Update Rules
- Vault/secret must exist and not be deleted.
- Caller must be contributor-authorized.
- `If-Match` ETag must match current `Version`.
- Update may include value and/or reader group.
- If value changes, it is re-encrypted with active key.
- Modified metadata updated; new ETag returned.

### 5.7 Secret Delete Rules
- Vault/secret must exist.
- Caller must be contributor-authorized.
- If already deleted, operation is idempotent success.
- ETag must match when transitioning to deleted.
- Uses soft-delete (flag + modified audit fields).

### 5.8 Secret Restore Rules
- Vault/secret must exist.
- Caller must be contributor-authorized.
- If not deleted, returns success without changing row.
- Restoring clears `IsDeleted` and updates modified metadata.

---

## 6. CQRS Pipeline Behaviors

Registered generic behaviors:
1. Correlation logging behavior
2. Validation behavior
3. Transaction behavior
4. Audit behavior

Intent:
- keep handler code focused on use-case rules,
- standardize cross-cutting concerns,
- preserve consistency and traceability across commands/queries.

---

## 7. Error Mapping Contract

Failures emitted by the facade and handlers (in order of check):

| Code | HTTP | Emitted by | Condition |
|---|---|---|---|
| `vault.invalid_name` | 400 | `SecretsApplicationService` | Vault name fails format validation before CQRS dispatch |
| `secret.invalid_name` | 400 | `SecretsApplicationService` | Secret name fails format/length validation before CQRS dispatch |
| `secret.value_too_large` | 400 | `SecretsApplicationService` | Secret value exceeds 128 KiB (`SecretConstants.MaxSecretValueLength`) |
| `reader_group.invalid` | 400 | Create/Update handlers | Reader group cannot be resolved to a valid Windows SID |
| `authorization.forbidden` | 403 | All handlers | Caller SID is not authorized for the requested operation |
| `vault.not_found` | 404 | Create handler | Vault does not exist |
| `secret.not_found` | 404 | Read/Update/Delete/Restore handlers | Secret does not exist or is in an incompatible state |
| `secret.duplicate` | 409 | Create handler | Secret name already exists in the same vault |
| `concurrency.etag_mismatch` | 409 | Update/Delete handlers | `If-Match` ETag does not match the current `Version` |

These codes are consumed by REST handler mappers to produce HTTP responses.

---

## 8. Dependency Injection Registration

`AddVaultBusiness` registers:
- identity/authz/group/concurrency/clock services,
- crypto adapter (`ISecretCryptoService`) and underlying crypto service,
- CQRS buses,
- command/query handlers,
- pipeline behaviors,
- `ISecretsService` → `SecretsApplicationService`.

---

## 9. Sequence Example — Update Secret

```mermaid
sequenceDiagram
    participant API as REST/Caller
    participant App as ISecretsService
    participant Bus as CommandBus
    participant H as UpdateSecretCommandHandler
    participant SR as ISecretRepository
    participant CR as ISecretCryptoService

    API->>App: UpdateSecretAsync(vaultName, name, command, ifMatch, context)
    App->>Bus: Dispatch UpdateSecretCommand
    Bus->>H: HandleAsync(command)
    H->>SR: GetSecretWriteContextAsync(vaultName, secretName)
    Note over SR: Single LEFT JOIN: Vault + active VaultKey + Secret
    SR-->>H: SecretWriteContext (vault SIDs, key thumbprint/bindingId, existing crypto fields, Version)
    H->>H: CanManageSecret check
    H->>H: ETag match check (concurrencyService.IsMatch)
    alt value changed
      H->>CR: EncryptAsync(newValue, thumbprint, bindingId)
      CR-->>H: EncryptedSecretMaterial
    end
    H->>SR: UpdateAndReturnAsync(secretId, ciphertext, nonce, encryptedDek, readerSid, modifiedBy, utcNow)
    Note over SR: UPDATE with OUTPUT clause — no post-write re-fetch
    SR-->>H: SecretWriteResult (Version, ModifiedAt)
    H-->>Bus: BusinessResult.Success(UpdateSecretResponse + new ETag)
    Bus-->>App: result
    App-->>API: result with new ETag
```

---

## 10. Non-Functional Notes

- Uses abstractions for time (`IClock`) and identity resolution for deterministic tests.
- Cancellation tokens are honored at handler entry and key points.
- Implementation is designed for API and non-API clients by keeping transport concerns out of this layer.

---

## 11. Current Known Gaps / Evolution Areas

- Authorization policy is intentionally strict on owner behavior; if owner read/manage should be enabled later, this is a business-policy change point.
- Current concurrency relies on backing `Version` bytes from persistence layer.
- Additional secret workflows (key rotation roll-forward, bulk operations, policy administration) can be added via new CQRS handlers without changing facade contract shape.
