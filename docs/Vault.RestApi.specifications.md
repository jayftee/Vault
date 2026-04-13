# Vault.RestApi — Reverse-Engineered Specification

## 1. Purpose

`Vault.RestApi` exposes Vault secret operations over HTTP using ASP.NET Core minimal APIs.

It acts as a transport adapter over `Vault.Core` and does not implement core domain rules itself.

---

## 2. API Surface (Current)

Base route group:
- `/api/v1/vaults/{vaultName}/secrets`

The `{vaultName}` segment is the human-readable vault identifier, **not** an internal GUID. Vault names follow Azure Key Vault naming rules (see Section 6.7).

Endpoints:
1. `GET /api/v1/vaults/{vaultName}/secrets` — list secrets
2. `POST /api/v1/vaults/{vaultName}/secrets` — create secret
3. `GET /api/v1/vaults/{vaultName}/secrets/{name}` — read secret
4. `PUT /api/v1/vaults/{vaultName}/secrets/{name}` — update/rotate secret
5. `DELETE /api/v1/vaults/{vaultName}/secrets/{name}` — soft-delete secret
6. `POST /api/v1/vaults/{vaultName}/secrets/{name}/restore` — restore secret

Also includes health routes module (`MapHealthRoutes`):
- `GET /api/v1/health/live` — anonymous liveness probe (process running).
- `GET /api/v1/health/ready` — anonymous readiness probe (opens real DB connection).
- `GET /api/v1/health/status` — authenticated operational status (telemetry counters, audit queue depth, DB liveness, uptime).

---

## 3. Request Processing Model

Each endpoint delegates to a dedicated handler class:
- `ListSecretsHandler`
- `CreateSecretHandler`
- `GetSecretHandler`
- `UpdateSecretHandler`
- `DeleteSecretHandler`
- `RestoreSecretHandler`
- `HealthStatusHandler` (status endpoint — returns telemetry, queue depth, DB state, uptime)

Handlers perform:
1. lightweight transport validation,
2. map `HttpContext` → `RequestContext`,
3. call `ISecretsService`,
4. map `BusinessResult` to HTTP result,
5. set headers (`ETag`, `Location`) where required.

---

## 4. Context Mapping

`RequestContextMapper` derives identity and metadata from `HttpContext`:
- identity name,
- SID (`PrimarySid` or `Sid` claim),
- group SID claims,
- correlation id (trace identifier fallback),
- remote IP,
- API version marker.

This context is passed unchanged to business layer policy/audit logic.

---

## 5. Business Result to HTTP Mapping

`ResultMapper.MapFailure(error, details, statusCode)` standardizes failures:
- 400 → bad request payload
- 401 → unauthenticated
- 403 → forbidden
- 404 → not found
- 409 → concurrency conflict (ETag mismatch)
- default → 500 with generated correlation id

Success bodies are endpoint-specific and include ETag headers for versioned resources.

---

## 6. Endpoint Behavior Details

### 6.1 List Secrets
- Inputs: query parameters `limit` (default 50, max 500), `offset` (default 0), `nameFilter` (optional), `showDeleted` (default false).
- Handler rejects `limit <= 0` with `400 Bad Request` before calling the business layer.
- Handler rejects `offset < 0` with `400 Bad Request` before calling the business layer.
- `limit` is silently clamped to a maximum of 500 (`Math.Min(limit, 500)`) before dispatch.
- Delegates to `ListSecretsAsync(vaultName, ...)`. Business failure is returned as `StatusCode(n)` directly.
- On success returns a collection payload with paging metadata: `{ items, limit, offset, total }`.

### 6.2 Create Secret
- Validates `name` is non-empty and `value` is non-empty and non-whitespace; returns `400` if either fails.
- Validates `value` does not exceed 128 KB; returns `400` if exceeded (enforced at handler and again in business layer for defence-in-depth).
- Delegates to `CreateSecretAsync(vaultName, ...)`.
- On success:
  - `201 Created`
  - `Location: /api/v1/vaults/{vaultName}/secrets/{name}` (written once via `Results.Created`)
  - `ETag` header for the concurrency token
  - Body: `{ name, createdAt, lastUpdatedAt }`

### 6.3 Get Secret
- Delegates to `GetSecretAsync(vaultName, name, ...)`.
- Supports output format negotiation via the `Accept` request header:
  - `Accept: application/json` (or absent, or `*/*`) → JSON response (default, backward compatible).
  - `Accept: application/octet-stream` → raw bytes response, no JSON wrapping.
  - Any other explicit value → `406 Not Acceptable`.
- Only Get Secret supports dual output formats. All other endpoints return fixed JSON contracts.

#### Output Format Rationale: Memory Safety vs. Compatibility

**`application/json` (default):** Ensures broad compatibility. Any HTTP client and any programming language can parse JSON. Trade-off: the secret value must be converted to a UTF-8 string, which materializes it on the managed heap vulnerably to:
  - String interning (CLR caches and reuses strings)
  - GC heap forensics (memory pages may be scanned post-process)
  - Swap file leakage (strings can spill to disk)

**`application/octet-stream` (recommended for sensitive secrets):** Eliminates the above attack vectors. Vault writes the raw decrypted bytes directly from a pinned, unmanaged buffer into the HTTP response pipe, then immediately zeroizes the buffer. The secret never touches the managed heap. This is the cryptographic best-practice approach used by TLS implementations for session keys.

For applications handling high-value secrets (database credentials, API keys, signing keys), octet-stream is the documented preferred approach.

- On success: `200 OK` with `ETag` response header.
  - JSON branch: `{ name, value, createdAt, lastUpdatedAt }`
  - Octet-stream branch: raw secret bytes; `Content-Type: application/octet-stream`.
- The decrypted secret value is written directly to the HTTP response pipe from a pinned buffer and never materialised as a CLR `string` on the managed heap (SA-002 / CWE-316).

### 6.4 Update Secret
- Requires `If-Match` header; returns `400` if absent.
- Validates `If-Match` is a well-formed weak ETag (`W/"<value>"`); returns `400` if malformed.
- Requires at least one of `value` or `readerGroup` in the body; returns `400` if both are null.
- Validates `value` does not exceed 128 KB if supplied; returns `400` if exceeded.
- Delegates to `UpdateSecretAsync(vaultName, name, ...)`.
- On success: `200 OK` with `{ name, lastUpdatedAt }` + new `ETag` response header.

### 6.5 Delete Secret
- Requires `If-Match` header; returns `400` if absent.
- Validates `If-Match` is a well-formed weak ETag (`W/"<value>"`); returns `400` if malformed.
- Delegates to `DeleteSecretAsync(vaultName, name, ifMatch, ...)`.
- On success: `204 No Content`.

### 6.6 Restore Secret
- Delegates to `RestoreSecretAsync(vaultName, name, ...)`.
- On success: `200 OK` with restore response metadata.

### 6.7 Vault Name Validation

Both the RestApi layer (fast rejection) and the `SecretsApplicationService` business layer (defence-in-depth) enforce Azure Key Vault naming rules:

| Rule | Constraint |
|---|---|
| Length | 3–24 characters |
| Allowed characters | `[a-zA-Z0-9-]` |
| First character | Must be a letter |
| Last character | Must be a letter or digit |
| No consecutive hyphens | `--` is not allowed |

The business layer resolves the `vaultName` to its internal `VaultId` (GUID) via `IVaultRepository.GetByNameAsync` before dispatching CQRS commands. A name that does not match any vault returns `404 Not Found`.

---

## 7. Dependency Injection and Hosting

`Program` composition includes:
- Serilog logging,
- OpenAPI + Scalar UI in development,
- `AddAuthentication(IISDefaults.AuthenticationScheme)` — IIS Windows Authentication; the in-process IIS module performs the NTLM/Kerberos handshake and injects a fully-populated `WindowsPrincipal` before `UseAuthentication` runs. IIS must be configured with Windows Authentication only and anonymous access disabled.
- `AddAuthorization()`,
- `AddVaultData(...)`,
- `AddVaultCommon(...)`,
- `AddVaultBusiness()`,
- `IRequestCorrelation` / `RequestCorrelation` from `Vault.Common` (scoped),
- transient registration of endpoint handlers.

HTTP pipeline order:
1. `UseHttpsRedirection`
2. Security headers middleware (see Section 12)
3. `UseAuthentication`
4. Correlation middleware — reads `X-Correlation-ID` request header (or generates a new GUID), resolves `UserName` from `HttpContext.User.Identity.Name`, populates the scoped `RequestCorrelation`, echoes `X-Correlation-ID` in the response header, and pushes `RequestId` + `UserName` to `LogContext` for the remainder of the request pipeline.
5. `UseAuthorization`
6. Route modules

Domain authorization decisions (owner/contributor/reader SID checks) are handled exclusively in the business layer.

---

## 8. Mermaid: HTTP Pipeline and API to Business Interaction

### 8.1 HTTP Pipeline

```mermaid
flowchart TD
    IIS[IIS — Windows Auth handshake<br/>NTLM/Kerberos] --> HTTPS[UseHttpsRedirection]
    HTTPS --> SEC[Security Headers Middleware<br/>HSTS · nosniff · X-Frame-Options<br/>Cache-Control: no-store on /api]
    SEC --> AUTHN[UseAuthentication<br/>WindowsPrincipal injected by IIS]
    AUTHN --> CORR[Correlation Middleware<br/>Reads/generates X-Correlation-ID<br/>Populates RequestCorrelation scope<br/>Pushes RequestId + UserName to LogContext]
    CORR --> AUTHZ[UseAuthorization]
    AUTHZ --> R[SecretsRoutes / HealthRoutes]
```

### 8.2 API to Business Interaction

```mermaid
flowchart TD
    C[HTTP Client] --> R[SecretsRoutes]
    C --> HR[HealthRoutes]
    R --> H1[ListSecretsHandler]
    R --> H2[CreateSecretHandler]
    R --> H3[GetSecretHandler]
    R --> H4[UpdateSecretHandler]
    R --> H5[DeleteSecretHandler]
    R --> H6[RestoreSecretHandler]
    HR --> H7[HealthStatusHandler]

    H1 --> M[RequestContextMapper]
    H2 --> M
    H3 --> M
    H4 --> M
    H5 --> M
    H6 --> M

    H1 --> S[ISecretsService]
    H2 --> S
    H3 --> S
    H4 --> S
    H5 --> S
    H6 --> S

    S --> B[Vault.Core CQRS]
    H7 --> AT[AuditTelemetry]
    H7 --> CH[Channel AuditEntry]
    H7 --> CF[ISqlConnectionFactory]
    H1 --> RM[ResultMapper]
    H2 --> RM
    H3 --> RM
    H4 --> RM
    H5 --> RM
    H6 --> RM
```

---

## 9. Sequence Diagrams — All Secret Endpoints

### 9.1 List Secrets — GET /api/v1/vaults/{vaultName}/secrets

```mermaid
sequenceDiagram
    participant Client
    participant Route as GET /secrets
    participant Handler as ListSecretsHandler
    participant Ctx as RequestContextMapper
    participant Biz as ISecretsService
    participant Map as ResultMapper

    Client->>Route: GET with query params (limit, offset, nameFilter, showDeleted)
    Route->>Handler: Handle(httpContext, vaultName, ...)
    Handler->>Handler: validate limit > 0 and offset >= 0
    Handler->>Ctx: FromHttpContext(httpContext)
    Ctx-->>Handler: RequestContext
    Handler->>Biz: ListSecretsAsync(vaultName, request, context)
    alt success
      Biz-->>Handler: BusinessResult.Success(ListSecretsResponse)
      Handler-->>Client: 200 OK + { items, limit, offset, total }
    else failure
      Biz-->>Handler: BusinessResult.Failure(statusCode)
      Handler-->>Client: StatusCode(n)
    end
```

### 9.2 Create Secret — POST /api/v1/vaults/{vaultName}/secrets

```mermaid
sequenceDiagram
    participant Client
    participant Route as POST /secrets
    participant Handler as CreateSecretHandler
    participant Ctx as RequestContextMapper
    participant Biz as ISecretsService
    participant Map as ResultMapper

    Client->>Route: POST { name, value, readerGroup? }
    Route->>Handler: Handle(httpContext, vaultName, request)
    Handler->>Handler: validate name non-empty → 400
    Handler->>Handler: validate value non-empty/non-whitespace → 400
    Handler->>Handler: validate value ≤ 128 KB → 400
    Handler->>Ctx: FromHttpContext(httpContext)
    Ctx-->>Handler: RequestContext
    Handler->>Biz: CreateSecretAsync(vaultName, command, context)
    alt success
      Biz-->>Handler: BusinessResult.Success(CreateSecretResponse)
      Handler-->>Client: 201 Created + Location + ETag + { name, createdAt, lastUpdatedAt }
    else failure
      Biz-->>Handler: BusinessResult.Failure(statusCode)
      Handler->>Map: MapFailure(...)
      Map-->>Client: mapped HTTP error
    end
```

### 9.3 Get Secret — GET /api/v1/vaults/{vaultName}/secrets/{name}

```mermaid
sequenceDiagram
    participant Client
    participant Route as GET /secrets/{name}
    participant Handler as GetSecretHandler
    participant Ctx as RequestContextMapper
    participant Biz as ISecretsService
    participant SJR as SecretJsonResult
    participant SOR as SecretOctetStreamResult
    participant Map as ResultMapper

    Client->>Route: GET secret by name [Accept: ?]
    Route->>Handler: Handle(httpContext, vaultName, name, acceptHeader)
    Handler->>Handler: ResolveOutputFormat(acceptHeader)
    alt unsupported explicit Accept
      Handler-->>Client: 406 Not Acceptable
    end
    Handler->>Ctx: FromHttpContext(httpContext)
    Ctx-->>Handler: RequestContext
    Handler->>Biz: GetSecretAsync(vaultName, name, context)
    alt success
      Biz-->>Handler: BusinessResult.Success(SecretDisposableResponse)
      Handler->>Handler: set ETag response header
      alt Accept: application/json (or absent / wildcard)
        Handler->>SJR: new SecretJsonResult(response)
        Note over SJR: Writes bytes via Utf8JsonWriter.<br/>No CLR string materialised.<br/>Pinned buffer zeroed on dispose.
        SJR-->>Client: 200 OK + { name, value, createdAt, lastUpdatedAt } + ETag
      else Accept: application/octet-stream
        Handler->>SOR: new SecretOctetStreamResult(response)
        Note over SOR: Writes raw bytes to response pipe.<br/>Content-Type: application/octet-stream.<br/>Pinned buffer zeroed on dispose.
        SOR-->>Client: 200 OK + raw bytes + ETag
      end
    else failure
      Biz-->>Handler: BusinessResult.Failure(statusCode)
      Handler->>Map: MapFailure(...)
      Map-->>Client: mapped HTTP error
    end
```

### 9.4 Update Secret — PUT /api/v1/vaults/{vaultName}/secrets/{name}

```mermaid
sequenceDiagram
    participant Client
    participant Route as PUT /secrets/{name}
    participant Handler as UpdateSecretHandler
    participant Ctx as RequestContextMapper
    participant Biz as ISecretsService
    participant Map as ResultMapper

    Client->>Route: PUT with If-Match header + { value?, readerGroup? }
    Route->>Handler: Handle(httpContext, vaultName, name, request, ifMatch)
    Handler->>Handler: reject missing If-Match → 400
    Handler->>Handler: reject malformed ETag format → 400
    Handler->>Handler: reject body with no fields → 400
    Handler->>Handler: validate value ≤ 128 KB if supplied → 400
    Handler->>Ctx: FromHttpContext(httpContext)
    Ctx-->>Handler: RequestContext
    Handler->>Biz: UpdateSecretAsync(vaultName, name, command, ifMatch, context)
    alt success
      Biz-->>Handler: BusinessResult.Success(UpdateSecretResponse)
      Handler-->>Client: 200 OK + { name, lastUpdatedAt } + new ETag
    else failure
      Biz-->>Handler: BusinessResult.Failure(statusCode)
      Handler->>Map: MapFailure(...)
      Map-->>Client: mapped HTTP error
    end
```

### 9.5 Delete Secret — DELETE /api/v1/vaults/{vaultName}/secrets/{name}

```mermaid
sequenceDiagram
    participant Client
    participant Route as DELETE /secrets/{name}
    participant Handler as DeleteSecretHandler
    participant Ctx as RequestContextMapper
    participant Biz as ISecretsService
    participant Map as ResultMapper

    Client->>Route: DELETE with If-Match header
    Route->>Handler: Handle(httpContext, vaultName, name, ifMatch)
    Handler->>Handler: reject missing If-Match → 400
    Handler->>Handler: reject malformed ETag format → 400
    Handler->>Ctx: FromHttpContext(httpContext)
    Ctx-->>Handler: RequestContext
    Handler->>Biz: DeleteSecretAsync(vaultName, name, ifMatch, context)
    alt success
      Biz-->>Handler: BusinessResult.Success(true)
      Handler-->>Client: 204 No Content
    else failure
      Biz-->>Handler: BusinessResult.Failure(statusCode)
      Handler->>Map: MapFailure(...)
      Map-->>Client: mapped HTTP error
    end
```

### 9.6 Restore Secret — POST /api/v1/vaults/{vaultName}/secrets/{name}/restore

```mermaid
sequenceDiagram
    participant Client
    participant Route as POST /secrets/{name}/restore
    participant Handler as RestoreSecretHandler
    participant Ctx as RequestContextMapper
    participant Biz as ISecretsService
    participant Map as ResultMapper

    Client->>Route: POST restore request
    Route->>Handler: Handle(httpContext, vaultName, name)
    Handler->>Ctx: FromHttpContext(httpContext)
    Ctx-->>Handler: RequestContext
    Handler->>Biz: RestoreSecretAsync(vaultName, name, context)
    alt success
      Biz-->>Handler: BusinessResult.Success(RestoreSecretResponse)
      Handler-->>Client: 200 OK + restore metadata
    else failure
      Biz-->>Handler: BusinessResult.Failure(statusCode)
      Handler->>Map: MapFailure(...)
      Map-->>Client: mapped HTTP error
    end
```

---

## 10. Contract Notes for BA and Integrators

- API expresses intent in plain resource verbs and status codes.
- Concurrency is explicit via `If-Match` and `ETag`.
- Authorization outcomes are deterministic but policy-defined in business layer.
- Error payloads include consistent `error` and optional `details` structure.

---

## 11. Security Model

### 11.1 Authentication
The API relies on **IIS Windows Authentication** (Negotiate/Kerberos/NTLM). IIS performs the protocol handshake and injects a `WindowsPrincipal` into the ASP.NET Core pipeline. Anonymous access must be disabled at the IIS level. `AddAuthentication(IISDefaults.AuthenticationScheme)` declares the expected scheme so `UseAuthentication` honours the injected identity.

### 11.2 Authorization
Domain access control is enforced in the business layer by `IAuthorizationService`:
- **Contributor SID** — may manage (create, update, delete, restore) and read secrets.
- **Reader SID** — may read secrets only.
- **Owner SID** — explicitly denied all REST API access (by design: admin operations are CLI-only).

Authorization is checked **before** secret existence is queried, using vault-level SIDs available from a LEFT JOIN. This prevents secret-name existence oracles: unauthorized callers always receive `403` regardless of whether the secret exists.

### 11.3 Authorization Scope
Soft-deleted vaults are fully gated: all operations on a soft-deleted vault return `404`.

### 11.4 Audit Log
All auditable operations are recorded by `AuditPipelineBehavior` via `IAuditSink`. Each `AuditEntry` captures: operation, vault name, secret name, caller identity, caller SID, caller IP, success flag, status code, details, API version, correlation ID, and UTC timestamp. Authorization failures (401/403) are logged at `Warning` level; all other outcomes at `Information`.

### 11.5 HTTP Security Headers
All responses include:
- `Strict-Transport-Security: max-age=31536000`
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`

Additionally, responses to routes under `/api` include:
- `Cache-Control: no-store`

(Scalar UI routes are excluded from `Cache-Control: no-store` to allow asset caching in development.)

### 11.6 Input Validation
| Field | Constraint | Enforced at |
|---|---|---|
| Vault name | 3–24 chars, `[a-zA-Z0-9-]`, no leading/trailing hyphen, no `--` | Handler + business layer |
| Secret name | 1–127 chars, `[a-zA-Z0-9-]`, starts with letter or digit | Handler + business layer |
| Secret value | Non-empty, non-whitespace, max 128 KB | Handler + business layer |
| `If-Match` | Must be present and match `W/"<value>"` format | Handler (Update and Delete) |
| `limit` | Must be > 0; silently clamped to 500 | Handler |
| `offset` | Must be ≥ 0 | Handler |
