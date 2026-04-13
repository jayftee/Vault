# Vault.RestApi — Functional Specification

**Audience:** developers tasked with reimplementing or replacing this service from scratch.

This document provides everything required to rebuild `Vault.RestApi` with full fidelity: contracts, data shapes, validation rules, authorization rules, error codes, security behaviours, and infrastructure requirements.

---

## Table of Contents

1. [Purpose and Deployment Context](#1-purpose-and-deployment-context)
2. [Project Dependencies](#2-project-dependencies)
3. [Cross-Project Contracts](#3-cross-project-contracts)
4. [Endpoint Reference](#4-endpoint-reference)
5. [Error Code Catalogue](#5-error-code-catalogue)
6. [Authorization Model](#6-authorization-model)
7. [Security Design](#7-security-design)
8. [CQRS Pipeline](#8-cqrs-pipeline)
9. [Audit System](#9-audit-system)
10. [ETag and Concurrency](#10-etag-and-concurrency)
11. [Health Endpoints](#11-health-endpoints)
12. [Configuration Reference](#12-configuration-reference)
13. [IIS Deployment Requirements](#13-iis-deployment-requirements)

---

## 1. Purpose and Deployment Context

`Vault.RestApi` is the **data plane** of the Vault system. It exposes secret read/write operations over HTTPS for applications and services running inside the corporate intranet.

**What it is:**
- An ASP.NET Core minimal API hosted in IIS in-process.
- A thin transport adapter: all business rules live in `Vault.Core`.
- The only production consumer of `ISecretsService`.

**What it is not:**
- An admin plane. Vault creation, key rotation, and purge are CLI-only operations (`Vault.Command`).
- A public-facing API. It sits behind a corporate load balancer on a private network segment.

**Runtime invariants:**
- Windows Authentication only. Anonymous access is disabled at the IIS level. Every request carries a `WindowsPrincipal` before it reaches the ASP.NET Core pipeline.
- All communication is HTTPS (TLS enforced by IIS and HSTS header).
- There is no session state. The API is stateless; all caller identity comes from the Windows token injected per-request.

---

## 2. Project Dependencies

```mermaid
graph TD
    RA[Vault.RestApi<br/>Minimal API / HTTP transport] --> BIZ[Vault.Core<br/>ISecretsService · CQRS · AuthorizationService]
    BIZ --> DATA[Vault.Data<br/>ISecretRepository · IVaultRepository · SqlClient]
    BIZ --> CRYPTO[Vault.Crypto<br/>Encryption · Decryption · SelfDestructSecret]
    BIZ --> GC[Vault.GuardClauses<br/>Input validation helpers]
```

`Vault.RestApi` references only `Vault.Core`. It must not reference `Vault.Data` or `Vault.Crypto` directly.

---

## 3. Cross-Project Contracts

### 3.1 `RequestContext`

Defined in `Vault.Core.Models`. Passed to every business operation. Created by `RequestContextMapper` from `HttpContext`.

```csharp
public sealed record RequestContext(
    string CallerIdentity,           // WindowsPrincipal.Identity.Name  (e.g. DOMAIN\user)
    string CallerSid,                // PrimarySid claim value
    IReadOnlyList<string> CallerGroupSids, // all GroupSid claims
    string CorrelationId,            // TraceIdentifier or generated GUID
    string? RemoteIp,                // HttpContext.Connection.RemoteIpAddress?.ToString()
    string ApiVersion);              // always "v1" in current routing
```

### 3.2 `BusinessError`

Structural error from the business layer, carried inside a failed `BusinessResult<T>`.

```csharp
public sealed record BusinessError(
    string Code,        // machine-readable code (e.g. "secret.not_found")
    string Message,     // human-readable message
    int StatusCode,     // suggested HTTP status code
    string? Details);   // optional additional context
```

### 3.3 `BusinessResult<T>`

Every `ISecretsService` method returns this. The API layer inspects `IsSuccess` and branches accordingly.

```csharp
public sealed class BusinessResult<T>
{
    public bool IsSuccess { get; }
    public T? Value { get; }           // non-null when IsSuccess == true
    public BusinessError? ErrorInfo { get; }
    public string? Error => ErrorInfo?.Message;
    public string? Details => ErrorInfo?.Details;
    public int? StatusCode => ErrorInfo?.StatusCode;

    public static BusinessResult<T> Success(T value);
    public static BusinessResult<T> Failure(string code, string message, int statusCode, string? details = null);
}
```

### 3.4 `ISecretsService`

The complete interface that the API layer calls. All methods accept a `CancellationToken` (forwarded from the HTTP request, so in-flight operations cancel cleanly when the client disconnects).

```csharp
public interface ISecretsService
{
    Task<BusinessResult<ListSecretsResponse>>
        ListSecretsAsync(
            string vaultName,
            ListSecretsRequest request,
            RequestContext context,
            CancellationToken cancellationToken = default);

    Task<BusinessResult<SecretDisposableResponse>>
        GetSecretAsync(
            string vaultName,
            string name,
            RequestContext context,
            CancellationToken cancellationToken = default);

    Task<BusinessResult<CreateSecretResponse>>
        CreateSecretAsync(
            string vaultName,
            CreateSecretCommand command,
            RequestContext context,
            CancellationToken cancellationToken = default);

    Task<BusinessResult<UpdateSecretResponse>>
        UpdateSecretAsync(
            string vaultName,
            string name,
            UpdateSecretCommand command,
            string ifMatch,
            RequestContext context,
            CancellationToken cancellationToken = default);

    Task<BusinessResult<bool>>
        DeleteSecretAsync(
            string vaultName,
            string name,
            string ifMatch,
            RequestContext context,
            CancellationToken cancellationToken = default);

    Task<BusinessResult<RestoreSecretResponse>>
        RestoreSecretAsync(
            string vaultName,
            string name,
            RequestContext context,
            CancellationToken cancellationToken = default);
}
```

### 3.5 Request and Command DTOs

```csharp
// List
public sealed record ListSecretsRequest(
    int Limit = 50,
    int Offset = 0,
    string? NameFilter = null,
    bool ShowDeleted = false);

// Create
public sealed record CreateSecretCommand(
    string Name,
    string Value,
    string ReaderGroup);  // required — must be a valid Windows SID

// Update
public sealed record UpdateSecretCommand(
    string? Value,          // null means "do not change value"
    string? ReaderGroup);   // null means "do not change reader group"
```

### 3.6 Response DTOs

```csharp
// List
public sealed record SecretListItem(
    string Name,
    DateTime CreatedAt,
    DateTime LastUpdatedAt,
    bool IsDeleted);

public sealed record ListSecretsResponse(
    IReadOnlyList<SecretListItem> Items,
    int Limit,
    int Offset,
    int Total);

// Create
public sealed record CreateSecretResponse(
    string Name,
    DateTime CreatedAt,
    DateTime LastUpdatedAt,
    string ETag);

// Update
public sealed record UpdateSecretResponse(
    string Name,
    DateTime LastUpdatedAt,
    string ETag);

// Delete — BusinessResult<bool>, no dedicated response record

// Restore
public sealed record RestoreSecretResponse(
    string Name,
    DateTime LastUpdatedAt);

// Get — SecretDisposableResponse (special; see §7.2)
public sealed class SecretDisposableResponse : IDisposable
{
    public string Name { get; }
    public SelfDestructSecret PlaintextValue { get; } // NOT a string — bytes only
    public DateTime CreatedAt { get; }
    public DateTime LastUpdatedAt { get; }
    public string ETag { get; }

    public void Dispose(); // zeroes the pinned buffer
}
```

---

## 4. Endpoint Reference

Base path: `/api/v1/vaults/{vaultName}/secrets`

The `{vaultName}` path segment is the human-readable vault identifier, **not** an internal GUID. All endpoints except health are in this group.

---

### 4.1 List Secrets

| Property | Value |
|---|---|
| Method | `GET` |
| Route | `/api/v1/vaults/{vaultName}/secrets` |
| Authentication | Required (Windows) |
| Authorization | Contributor or Reader (see §6) |

**Query parameters:**

| Parameter | Type | Default | Constraints |
|---|---|---|---|
| `limit` | `int` | `50` | Must be > 0; silently clamped to 500 before dispatch |
| `offset` | `int` | `0` | Must be ≥ 0 |
| `nameFilter` | `string?` | `null` | Optional substring filter |
| `showDeleted` | `bool` | `false` | Includes soft-deleted secrets when true |

**Handler validation (400 before calling business layer):**
- `limit <= 0` → `400 Bad Request`
- `offset < 0` → `400 Bad Request`

**Success response — `200 OK`:**
```json
{
  "items": [
    {
      "name": "db-password",
      "createdAt": "2025-01-01T00:00:00Z",
      "lastUpdatedAt": "2025-01-15T12:00:00Z",
      "isDeleted": false
    }
  ],
  "limit": 50,
  "offset": 0,
  "total": 1
}
```

> `items` contains only secrets the caller is authorized to see (contributor sees all; individual reader sees only their secret). `total` reflects the post-authorization count.

---

### 4.2 Create Secret

| Property | Value |
|---|---|
| Method | `POST` |
| Route | `/api/v1/vaults/{vaultName}/secrets` |
| Authentication | Required (Windows) |
| Authorization | Contributor only |
| Content-Type | `application/json` |

**Request body:**
```json
{
  "name": "db-password",
  "value": "s3cr3t!",
  "readerGroup": "S-1-5-21-..."
}
```

| Field | Type | Required | Constraints |
|---|---|---|---|
| `name` | `string` | Yes | Non-empty; 1–127 chars; `[a-zA-Z0-9-]`; starts with letter or digit |
| `value` | `string` | Yes | Non-empty; non-whitespace; max 128 KB |
| `readerGroup` | `string` | **Yes** | Valid Windows SID or group name; resolved by business layer; may not be null or empty |

**Handler validation (400 before calling business layer):**
1. `name` null or empty → `400`
2. `value` null, empty, or whitespace → `400`
3. `readerGroup` null or empty → `400` with message `"readerGroup is required"`
4. `name` does not satisfy secret name format → `400` with message `"Secret name must be 1–127 characters containing only letters, digits, and hyphens."`
5. `value.Length > 131072` → `400` with message `"Secret value must not exceed 131,072 characters."`

**Success response — `201 Created`:**
- `Location: /api/v1/vaults/{vaultName}/secrets/{name}`
- `ETag: W/"<base64>"`

```json
{
  "name": "db-password",
  "createdAt": "2025-01-01T00:00:00Z",
  "lastUpdatedAt": "2025-01-01T00:00:00Z"
}
```

---

### 4.3 Get Secret

| Property | Value |
|---|---|
| Method | `GET` |
| Route | `/api/v1/vaults/{vaultName}/secrets/{name}` |
| Authentication | Required (Windows) |
| Authorization | Contributor or matching Reader SID |

No body required. The response format is negotiated via the `Accept` request header.

**Accept header negotiation:**

| Accept value | Response format |
|---|---|
| Absent or `*/*` | JSON (default — backward compatible) |
| `application/json` | JSON |
| `application/octet-stream` | Raw bytes (no JSON wrapping) |
| Any other explicit value | `406 Not Acceptable` |

This is the **only endpoint** that supports dual output formats. All other endpoints return fixed JSON contracts regardless of `Accept`.

**Success response — `200 OK` (JSON format):**
- `ETag: W/"<base64>"`
- `Content-Type: application/json; charset=utf-8`

```json
{
  "name": "db-password",
  "value": "<decrypted secret>",
  "createdAt": "2025-01-01T00:00:00Z",
  "lastUpdatedAt": "2025-01-15T12:00:00Z"
}
```

**Success response — `200 OK` (octet-stream format):**
- `ETag: W/"<base64>"`
- `Content-Type: application/octet-stream`
- Body: raw secret bytes (no JSON wrapping)

**Security — plaintext handling:**
Both output formats write secret bytes directly to the HTTP response pipe from a pinned buffer. The decrypted bytes never become a CLR `string` on the managed heap (mitigates CWE-316 — plaintext in memory dumps). The pinned buffer is zeroed immediately after the write completes. Any implementation must replicate this behaviour.

---

### 4.4 Update Secret

| Property | Value |
|---|---|
| Method | `PUT` |
| Route | `/api/v1/vaults/{vaultName}/secrets/{name}` |
| Authentication | Required (Windows) |
| Authorization | Contributor only |
| Required header | `If-Match: W/"<base64>"` |
| Content-Type | `application/json` |

**Request body:**
```json
{
  "value": "new-s3cr3t!",
  "readerGroup": "S-1-5-21-..."
}
```

| Field | Type | Required | Constraints |
|---|---|---|---|
| `value` | `string?` | No (but one field must be set) | Non-empty; max 128 KB if supplied |
| `readerGroup` | `string?` | No (but one field must be set) | Windows SID if supplied |

**Handler validation (400 before calling business layer):**
1. `If-Match` header absent → `400` with `"If-Match header required"`
2. `If-Match` does not match `W/"<value>"` format → `400` with `"If-Match must be a weak ETag in the form W/\"<value>\""`
3. Both `value` and `readerGroup` are null → `400` with `"at least one of value or readerGroup must be supplied"`
4. `value.Length > 131072` (if supplied) → `400` with `"Secret value must not exceed 131,072 characters."`

**Success response — `200 OK`:**
- `ETag: W/"<base64>"` (new ETag after the update)

```json
{
  "name": "db-password",
  "lastUpdatedAt": "2025-01-15T12:00:00Z"
}
```

---

### 4.5 Delete Secret (Soft Delete)

| Property | Value |
|---|---|
| Method | `DELETE` |
| Route | `/api/v1/vaults/{vaultName}/secrets/{name}` |
| Authentication | Required (Windows) |
| Authorization | Contributor only |
| Required header | `If-Match: W/"<base64>"` |

**Handler validation (400 before calling business layer):**
1. `If-Match` header absent → `400`
2. `If-Match` does not match `W/"<value>"` format → `400`

**Success response — `204 No Content` (no body).**

Deletion is a soft-delete. The record is flagged `IsDeleted = true` and remains in the database. It can be restored via §4.6.

---

### 4.6 Restore Secret

| Property | Value |
|---|---|
| Method | `POST` |
| Route | `/api/v1/vaults/{vaultName}/secrets/{name}/restore` |
| Authentication | Required (Windows) |
| Authorization | Contributor only |

No body or special headers required.

**Success response — `200 OK`:**
```json
{
  "name": "db-password",
  "lastUpdatedAt": "2025-01-20T09:00:00Z"
}
```

---

### 4.7 Vault Name Validation

Applied at both the handler layer (fast rejection) and the business layer (defence-in-depth).

| Rule | Constraint |
|---|---|
| Length | 3–24 characters |
| Allowed characters | `[a-zA-Z0-9-]` |
| First character | Must be a letter |
| Last character | Must be a letter or digit |
| Consecutive hyphens | `--` is not allowed |

---

### 4.8 Secret Name Validation

Applied at both the handler layer and the business layer.

| Rule | Constraint |
|---|---|
| Length | 1–127 characters |
| Allowed characters | `[a-zA-Z0-9-]` |
| First character | Must be a letter or digit |

---

## 5. Error Code Catalogue

All errors from `ISecretsService` carry a structured code used for programmatic handling.

### 5.1 Business-layer codes

| Code | HTTP | Trigger |
|---|---|---|
| `vault.invalid_name` | 400 | Vault name fails format validation in `SecretsApplicationService` (defence-in-depth; handler should reject first) |
| `vault.not_found` | 404 | No active vault matching `vaultName` exists in the database |
| `secret.invalid_name` | 400 | Secret name fails format validation in `SecretsApplicationService` |
| `secret.value_too_large` | 400 | Secret value exceeds 128 KB (131,072 bytes) |
| `secret.not_found` | 404 | Secret does not exist or is not visible to the caller at query time |
| `secret.duplicate` | 409 | A non-deleted secret with the same name already exists in the vault (Create only) |
| `authorization.forbidden` | 403 | Caller's SID does not grant access to this operation (see §6) |
| `concurrency.etag_mismatch` | 409 | The ETag in `If-Match` does not match the database version (Update, Delete) |
| `reader_group.invalid` | 400 | The supplied `readerGroup` could not be resolved to a valid Windows SID |

### 5.2 Handler-layer errors (not from business layer)

These originate in the handler and are returned as plain `BadRequest` before calling the business layer. They do not carry a structured code field:

| Condition | Response |
|---|---|
| `limit <= 0` | `400 { "error": "Invalid request", "details": "..." }` |
| `offset < 0` | `400 { "error": "Invalid request", "details": "..." }` |
| `name` or `value` missing (Create) | `400 { "error": "Invalid request", "details": "name and value are required" }` |
| `name` invalid format (Create handler) | `400 { "error": "Invalid request", "details": "Secret name must be 1–127 characters containing only letters, digits, and hyphens." }` |
| `value` too large (handler) | `400 { "error": "Invalid request", "details": "Secret value must not exceed 131,072 characters." }` |
| `If-Match` missing | `400 { "error": "Invalid request", "details": "If-Match header required" }` |
| `If-Match` malformed | `400 { "error": "Invalid request", "details": "If-Match must be a weak ETag in the form W/\"<value>\"" }` |
| Both `value` and `readerGroup` null (Update) | `400 { "error": "Invalid request", "details": "at least one of value or readerGroup must be supplied" }` |

### 5.3 `ResultMapper` — business-to-HTTP mapping

`ResultMapper.MapFailure(error, details, statusCode)` maps the business error to an `IResult`:

| Status Code | Response Shape |
|---|---|
| 400 | `{ "error": "<message>", "details": "<details>" }` |
| 401 | `{ "error": "<message>" }` |
| 403 | `{ "error": "<message>" }` |
| 404 | `{ "error": "<message>" }` |
| 409 | `{ "error": "<message>", "details": "<details>" }` |
| anything else | `{ "error": "<message>", "correlationId": "<new-guid>" }` with status 500 |

---

## 6. Authorization Model

### 6.1 Two-Gate Access Model

Every vault stores three SIDs in the database. The REST API evaluates exactly two of them.

- **Owner SID**: A Windows user or group SID. This identifies who is accountable for the vault itself — the person or team responsible for creating it, rotating its encryption certificate, and purging soft-deleted secrets. All of those activities happen through the CLI. The REST API never reads or evaluates the Owner SID. A caller who holds only the Owner role is not entrusted with day-to-day secret access, and the system enforces that boundary: they receive `403 Forbidden`, indistinguishable from a caller with no recorded entitlement whatsoever.

- **Contributor SID**: A Windows user or group SID. A caller whose primary SID or any group SID matches this value has full read, write, delete, and restore access to all secrets in the vault through the REST API.

- **Reader SID** (per-secret): A Windows user or group SID stored against an individual secret. A caller whose primary SID or any group SID matches this value may read that one secret. All mutating operations are denied.

Both Contributor SID and Reader SID accept either a single user SID (granting access to one named account) or a group SID (granting access to every current and future member of that security group). The REST API checks the caller's primary SID first, then each group SID in turn — whichever form is stored in the database will resolve correctly. A single stored SID therefore scales from a named individual all the way to an entire team with no change to the authorization logic.

### 6.2 `CanReadSecret` logic

Returns `true` when the caller's primary SID or any group SID matches either the vault's Contributor SID or the secret's Reader SID. The Contributor check runs first; if it passes, the Reader SID is not evaluated.

Returns `false` in all other cases, including when no Reader SID is configured for the secret.

**SID Evaluation Order:** Primary SID is checked before group membership for both gates. This means the stored SID resolves correctly whether an administrator chose to record an individual user SID or a group SID — both paths go through the same lookup.

```mermaid
flowchart TD
    A([Caller requests Read]) --> C{Is caller's SID or<br/>any group SID<br/>equal to Contributor SID?}
    C -- Yes --> ALLOW1[Access Granted]
    C -- No --> D{Is caller's SID or<br/>any group SID<br/>equal to Reader SID?}
    D -- Yes --> ALLOW2[Access Granted]
    D -- No --> DENY[403 Forbidden]
```

### 6.3 `CanManageSecret` logic

Returns `true` when the caller's primary SID or any group SID matches the vault's Contributor SID. All other callers — including Reader-only callers — are denied.

**SID Evaluation Order:** Primary SID is checked before group membership, mirroring the Read authorization model.

```mermaid
flowchart TD
    A([Caller requests Write/Delete/Restore]) --> C{Is caller's SID or<br/>any group SID<br/>equal to Contributor SID?}
    C -- Yes --> ALLOW[Access Granted]
    C -- No --> DENY[403 Forbidden]
```

### 6.4 Oracle Closure (Anti-Enumeration Design)

To prevent unauthorized callers from determining whether a secret exists by comparing `403` (forbidden) vs `404` (not found) responses, the business layer uses the following strategy:

1. The vault record and all its secrets are retrieved in a **single LEFT JOIN query**.
2. Authorization is checked **before** secret existence is evaluated.
3. If the caller is not authorized, `403 Forbidden` is returned regardless of whether the secret exists.

This means an unauthorized caller always receives `403`, never `404`, on Get/Update/Delete/Restore — they cannot enumerate secret names.

```mermaid
flowchart TD
    Q[LEFT JOIN: vault + secret rows] --> AUTH{Authorized?}
    AUTH -- No --> F403[403 Forbidden<br/>regardless of existence]
    AUTH -- Yes --> EXIST{Secret row<br/>exists?}
    EXIST -- No --> F404[404 Not Found]
    EXIST -- Yes --> OK[200 / 204 + data]
```

### 6.5 Soft-Deleted Vault Gate

If the vault itself has been soft-deleted, all operations on it return `404 Not Found`. No secret operations are permitted on a deleted vault.

---

## 7. Security Design

### 7.1 Authentication

Authentication is delegated entirely to IIS:
- IIS is configured with **Windows Authentication only** and **anonymous access disabled**.
- IIS performs the Kerberos/NTLM handshake and injects a fully-populated `WindowsPrincipal` into the ASP.NET Core request pipeline.
- `AddAuthentication(IISDefaults.AuthenticationScheme)` declares the expected scheme so `UseAuthentication` recognizes and honours the injected identity.
- No Negotiate NuGet package is required; the in-process IIS module handles the entire protocol.

### 7.2 Secret Value Protection

The decrypted secret value is handled through `SecretDisposableResponse` and either `SecretJsonResult` or `SecretOctetStreamResult`, chosen by `GetSecretHandler` based on the `Accept` request header:

1. The business layer returns a `SecretDisposableResponse` wrapping a `SelfDestructSecret` (pinned byte buffer, class from `Vault.Common.Security`).
2. `GetSecretHandler` resolves the output format from the `Accept` header (default: JSON; `application/octet-stream`: raw bytes; other explicit value: `406`).
3. For JSON: `SecretJsonResult.ExecuteAsync` opens a `Utf8JsonWriter` over the HTTP response pipe and calls `ConsumeBytes` to write bytes directly. The value is never a CLR `string`.
4. For octet-stream: `SecretOctetStreamResult.ExecuteAsync` calls `ConsumeBytes` and writes raw bytes directly to the response pipe. No JSON wrapping.
5. `ConsumeBytes` zeroes the buffer immediately on callback return.
6. `SecretDisposableResponse.Dispose()` is called in a `using` block (double-safety).
7. `SelfDestructSecret`'s finalizer provides orphan-safety: if `Dispose` is forgotten, the GC finalizer zeroes the buffer.

**The decrypted bytes are never a CLR `string` in either output format.** Any replacement must replicate this pattern; using `Results.Ok(new { value = decryptedString })` is a security defect.

```mermaid
sequenceDiagram
    participant H as GetSecretHandler
    participant B as ISecretsService
    participant SJR as SecretJsonResult
    participant SOR as SecretOctetStreamResult
    participant Pipe as HTTP Response Pipe

    H->>B: GetSecretAsync(...)
    B-->>H: SecretDisposableResponse<br/>(SelfDestructSecret — pinned byte[])
    H->>H: ResolveOutputFormat(acceptHeader)
    alt Accept: application/json or absent
      H->>SJR: new SecretJsonResult(response)
      SJR->>Pipe: Utf8JsonWriter → ConsumeBytes → zero buffer ✓
      Note over SJR: { name, value, createdAt, lastUpdatedAt }
    else Accept: application/octet-stream
      H->>SOR: new SecretOctetStreamResult(response)
      SOR->>Pipe: ConsumeBytes → raw bytes → zero buffer ✓
    end
    Note over SJR,SOR: Bytes never exist as CLR string
```

### 7.3 HTTP Security Headers

Implemented as inline middleware positioned after `UseHttpsRedirection` and before `UseAuthentication`:

| Header | Value | Scope |
|---|---|---|
| `Strict-Transport-Security` | `max-age=31536000` | All responses |
| `X-Content-Type-Options` | `nosniff` | All responses |
| `X-Frame-Options` | `DENY` | All responses |
| `Cache-Control` | `no-store` | `/api` routes only |

The `/api` scope restriction for `Cache-Control` preserves browser caching for Scalar (developer UI) static assets served outside the `/api` prefix in development.

### 7.4 Input Validation (Defence-in-Depth)

All validation is enforced at two levels:
1. **Handler** (fast rejection, no database round-trip).
2. **Business layer** (`SecretsApplicationService`) — catches anything that bypasses the handler.

See §4.7, §4.8, and §5 for the full validation table.

---

## 8. CQRS Pipeline

`Vault.Core` uses a custom lightweight CQRS pipeline. Commands flow through `ICommandBus`; queries flow through `IQueryBus`. Each bus wraps the handler in a chain of `IPipelineBehavior<TMessage, TResult>` instances registered in DI.

### 8.1 Behavior Registration Order

1. **`CorrelationLoggingPipelineBehavior`** — sets the correlation ID on the logging scope so all downstream log entries carry it.
2. **`ValidationPipelineBehavior`** — runs registered `IValidator<TMessage>` implementations (FluentValidation or similar). Short-circuits with a `400` result if validation fails.
3. **`TransactionPipelineBehavior`** — wraps the handler invocation in a database transaction via `ITransactionCoordinator`. Commits on success, rolls back on exception.
4. **`AuditPipelineBehavior`** — records an audit entry via `IAuditSink` after the handler returns (success or failure). Only messages implementing `IAuditableMessage` produce audit entries.

```mermaid
flowchart TD
    BUS[ICommandBus / IQueryBus] --> COR[1. CorrelationLoggingPipelineBehavior<br/>Set CorrelationId on log scope]
    COR --> VAL[2. ValidationPipelineBehavior<br/>Run IValidator — short-circuit on failure]
    VAL --> TXN[3. TransactionPipelineBehavior<br/>Begin DB transaction]
    TXN --> HDR[Handler<br/>Domain logic + DB queries]
    HDR --> TXN2[TransactionPipelineBehavior<br/>Commit on success · Rollback on exception]
    TXN2 --> AUD[4. AuditPipelineBehavior<br/>Write AuditEntry via IAuditSink]
    AUD --> CALLER[Return BusinessResult to Handler / REST layer]
```

### 8.2 Command Handlers

| Handler | Message type | Operation |
|---|---|---|
| `CreateSecretCommandHandler` | `CreateSecretCommand` | Resolves vault, checks contributor auth, checks for duplicate name, resolves reader group SID, encrypts, persists |
| `UpdateSecretCommandHandler` | `UpdateSecretCommand` | Resolves vault+secret (LEFT JOIN), checks contributor auth, validates ETag, re-encrypts/updates reader SID, persists |
| `SoftDeleteSecretCommandHandler` | `SoftDeleteSecretCommand` | Resolves vault+secret (LEFT JOIN), checks contributor auth, validates ETag, marks `IsDeleted = true` |
| `RestoreSecretCommandHandler` | `RestoreSecretCommand` | Resolves vault+secret including deleted, checks contributor auth, marks `IsDeleted = false` |

### 8.3 Query Handlers

| Handler | Message type | Operation |
|---|---|---|
| `ListSecretsQueryHandler` | `ListSecretsQuery` | Single vault-secret LEFT JOIN, per-row authorization filter, in-memory sort and pagination |
| `ReadSecretQueryHandler` | `ReadSecretQuery` | Resolves vault+secret (LEFT JOIN), checks read auth before existence, decrypts into pinned buffer |

---

## 9. Audit System

### 9.1 `AuditEntry` Record

Every auditable operation produces one `AuditEntry`:

```csharp
public sealed record AuditEntry(
    string VaultName,
    string? SecretName,
    string Operation,
    string PerformedBy,       // CallerIdentity (e.g. DOMAIN\user)
    string PerformedBySid,    // caller's primary SID
    string? CallerIp,         // remote IP from HttpContext
    bool Success,
    int? StatusCode,          // HTTP status code of the outcome
    string? Details,
    string ApiVersion,
    string CorrelationId,
    DateTime PerformedAtUtc);
```

### 9.2 `IAuditSink`

```csharp
public interface IAuditSink
{
    Task WriteAsync(AuditEntry entry, CancellationToken cancellationToken = default);
}
```

The production implementation registered in `AddVaultBusiness` is `CompositeAuditSink`, which fans out to both:
- `LoggingAuditSink` — writes the audit entry to the structured logger (Serilog).
- `AuditQueueSink` — enqueues the entry to the bounded `Channel<AuditEntry>` for async database persistence by `AuditDrainService`.

### 9.3 Log Levels

| Condition | Log level |
|---|---|
| `StatusCode` is 401 or 403 | `Warning` |
| All other outcomes | `Information` |

### 9.4 Log Message Format

```
Audit Operation={Operation} VaultName={VaultName} SecretName={SecretName}
     Success={Success} StatusCode={StatusCode} CallerIp={CallerIp}
     CorrelationId={CorrelationId}
```

All fields are structured (Serilog semantic logging), suitable for querying in any structured log sink.

---

## 10. ETag and Concurrency

### 10.1 Format

ETags are **weak ETags** in the standard HTTP format:

```
W/"<base64-encoded-version-bytes>"
```

Example: `W/"AAAAAAAAB9Q="`

### 10.2 Generation

The `ETag` is derived from the secret's version/rowversion bytes stored in the database, base64-encoded, and wrapped in the weak ETag format. The same bytes are used to generate and compare ETags.

### 10.3 Validation (Handler Layer)

The `If-Match` header on Update and Delete must:
1. Be present.
2. Match the regex pattern `^W/"[^"]*"$` (or equivalent: start with `W/"`, end with `"`, non-empty quoted string).

Failure returns `400 Bad Request` before any database call.

### 10.4 ETag Comparison (Business Layer)

The business layer strips the `W/"..."` envelope, base64-decodes the bytes, and compares them to the current version bytes from the database. A mismatch produces `concurrency.etag_mismatch` → `409 Conflict`.

### 10.5 ETag Response Headers

| Endpoint | ETag header returned |
|---|---|
| Create | Yes — `ETag` on `201 Created` |
| Get | Yes — `ETag` on `200 OK` |
| Update | Yes — updated `ETag` on `200 OK` |
| Delete | No |
| Restore | No |
| List | No |

---

## 11. Health Endpoints

### 11.1 Liveness

| Property | Value |
|---|---|
| Method | `GET` |
| Route | `/api/v1/health/live` |
| Authentication | Not required |
| Purpose | Confirms the process is running |

**Response:** `200 OK` (empty body) always.

### 11.2 Readiness

| Property | Value |
|---|---|
| Method | `GET` |
| Route | `/api/v1/health/ready` |
| Authentication | Not required |
| Purpose | Confirms the service can reach its dependencies |

**Logic:**
1. Attempts to open a real `SqlConnection` via `ISqlConnectionFactory.CreateConnection()`.
2. If the connection opens successfully → `200 OK`.
3. If the connection throws (database unreachable, firewall, wrong credentials) → `503 Service Unavailable`.

This is a live database probe, not a configuration-presence check.

### 11.3 Operational Status

| Property | Value |
|---|---|
| Method | `GET` |
| Route | `/api/v1/health/status` |
| Authentication | **Required** (Windows — any authenticated caller) |
| Purpose | Returns full operational state: telemetry counters, audit queue depth, database liveness, and uptime |

**Success response — `200 OK` (or `503` when database offline):**
```json
{
  "status": "Healthy",
  "startedAtUtc": "2026-03-15T08:00:00Z",
  "uptimeSeconds": 3600,
  "database": { "online": true },
  "auditQueue": {
    "depth": 0,
    "capacity": 1000,
    "dropped": 0,
    "flushFailures": 0,
    "failoverFiles": 0,
    "oldestFailoverFileUtc": null
  },
  "operations": {
    "reads": 142,
    "lists": 30,
    "creates": 10,
    "updates": 5,
    "deletes": 2,
    "restores": 0
  }
}
```

**Status values:**
- `"Healthy"` — database online, no failover files.
- `"Degraded"` — database online, but audit failover files exist (drain service fell behind).
- `"Unhealthy"` — database offline → `503 Service Unavailable`.

Returns `401` if the caller is unauthenticated.

---

## 12. Configuration Reference

All configuration is read from `appsettings.json` and its environment-specific overlays.

### 12.1 Required Keys

| Key | Type | Description |
|---|---|---|
| `ConnectionStrings:VaultDatabase` | `string` | ADO.NET connection string to SQL Server. Must use `Integrated Security=true` (service account). |
| `Vault:Crypto:VaultCertificateOid` | `string` | OID used to select the vault encryption certificate from the Windows certificate store. |

### 12.2 Optional Keys

| Key | Type | Default | Description |
|---|---|---|---|
| `Vault:Crypto:VaultCertificateFriendlyName` | `string` | — | Human-readable certificate name for diagnostics. |
| `Vault:Crypto:CacheExpiration` | `TimeSpan` | `"01:00:00"` | How long the KEK certificate is cached in memory. |
| `Vault:Crypto:EnableRevocationCheck` | `bool` | `true` | Controls OCSP/CRL revocation checking on the vault certificate. |
| `Logging:LogLevel:Default` | `string` | `"Information"` | Default log level. |
| `Logging:LogLevel:Microsoft.AspNetCore` | `string` | `"Warning"` | ASP.NET Core framework log level. |

### 12.3 Example `appsettings.json`

```json
{
  "Logging": {
    "LogLevel": {
      "Default": "Information",
      "Microsoft.AspNetCore": "Warning"
    }
  },
  "AllowedHosts": "*",
  "ConnectionStrings": {
    "VaultDatabase": "Data Source=<host>;Initial Catalog=<db>;Integrated Security=true;Encrypt=True;TrustServerCertificate=False"
  },
  "Vault": {
    "Crypto": {
      "VaultCertificateOid": "1.3.6.1.4.1.XXXXX.1.1",
      "VaultCertificateFriendlyName": "Vault Certificate",
      "CacheExpiration": "01:00:00",
      "EnableRevocationCheck": true
    }
  }
}
```

---

## 13. IIS Deployment Requirements

The following IIS configuration is mandatory. Deviating from it will break authentication or enable unauthorized access.

### 13.1 Authentication

| Setting | Required value |
|---|---|
| Windows Authentication | **Enabled** |
| Anonymous Authentication | **Disabled** |
| Forms Authentication | Disabled |
| Basic Authentication | Disabled |

### 13.2 Hosting Model

| Setting | Required value |
|---|---|
| Hosting model | **In-process** (`hostingModel="inprocess"` in `web.config`) |
| .NET runtime | .NET 10 or later |

### 13.3 HTTPS

| Setting | Required value |
|---|---|
| HTTPS binding | Required on port 443 (or custom) |
| HTTP → HTTPS redirect | Configured at IIS or load balancer level |
| TLS version | TLS 1.2 minimum, TLS 1.3 preferred |

### 13.4 Service Account

The IIS application pool identity must be a Windows domain account that:
- Has `db_datareader` + `db_datawriter` (or equivalent) on the VaultDatabase.
- Has `Read` access to the vault certificate in the Windows certificate store (Local Machine\My).

### 13.5 `web.config` Reference

```xml
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.webServer>
    <handlers>
      <add name="aspNetCore" path="*" verb="*"
           modules="AspNetCoreModuleV2"
           resourceType="Unspecified" />
    </handlers>
    <aspNetCore processPath="dotnet"
                arguments=".\Vault.RestApi.dll"
                stdoutLogEnabled="false"
                stdoutLogFile=".\logs\stdout"
                hostingModel="inprocess" />
  </system.webServer>
</configuration>
```

---

## Appendix: Key Design Decisions

These decisions are embedded in the implementation and must be preserved in any reimplementation.

| Decision | Rationale |
|---|---|
| Owner SID denied REST API access | Separation of duties: vault administration (lifecycle, key rotation, purge) is a CLI-only responsibility. Owners have no secrets to read via REST. |
| Auth checked before existence (LEFT JOIN pattern) | Prevents secret-name enumeration: unauthorized callers always see 403, never 404. |
| `SecretJsonResult` with pinned buffer | Prevents decrypted plaintext from appearing in memory dumps or surviving GC promotion. CLR strings are immutable and may linger in heap until next GC. |
| 128 KB value cap enforced at two layers | Handler provides fast rejection; business layer provides defence-in-depth in case the API is called directly or tested without the handler. |
| `Cache-Control: no-store` scoped to `/api` | Scalar (developer documentation UI) serves static assets outside `/api`. Applying no-store globally would break the Scalar page load. |
| CancellationToken forwarded end-to-end | Allows the database operation to cancel cleanly when the HTTP client disconnects, preventing wasted DB resources. |
| ETag format validated at handler before business layer | Avoids database round-trips on obviously malformed concurrency tokens and returns a clear error message to the caller. |
