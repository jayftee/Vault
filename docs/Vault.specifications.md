# Vault Platform — Integrated Reverse-Engineered Specification

## 1. Executive Summary

Vault is a layered secret-management platform composed of:
- `Vault.RestApi` (HTTP contract),
- `Vault.Core` (use-case, policy, CQRS orchestration),
- `Vault.Data` (SQL persistence with Dapper),
- `Vault.Crypto` (certificate-based cryptography),
- `Vault.Command` (administrative CLI),
- `Vault.Common` (cross-cutting infrastructure shared across projects),
- `Vault.GuardClauses` (cross-cutting input validation utility).

The current productized runtime story is strongest around REST secret lifecycle operations and their end-to-end path through business, crypto, and data layers.

---

## 2. Layered Responsibility Model

```mermaid
flowchart TD
    A[Clients: Apps, Operators, Automation] --> B[Vault.RestApi]
    A --> C[Vault.Command]

    B --> D[Vault.Core]
    C --> D

    D --> E[Vault.Data]
    D --> F[Vault.Crypto]
    D --> G[Vault.GuardClauses]

    C --> E
    C --> F
    C --> G

    B --> CM[Vault.Common]
    C --> CM

    E --> H[(SQL Server)]
    F --> I[(Windows Certificate Store)]
```

Business interpretation:
- API and CLI are channels.
- Core layer is policy and process brain.
- Data and Crypto provide storage and protection services.
- Guard clauses enforce quality and safety gates.
- Common provides zero-dependency cross-cutting infrastructure (request correlation, shared contracts) consumed by the entry-point projects.

---

## 3. REST-Centric End-to-End Story (All Current Secret Endpoints)

Base resource:
- `/api/v1/vaults/{vaultName}/secrets`

### Step 1 — List
`GET /api/v1/vaults/{vaultName}/secrets`
- Caller requests available secrets.
- Core layer filters based on authorization (contributor vs reader).
- Returns metadata list (not plaintext secret values).

### Step 2 — Create
`POST /api/v1/vaults/{vaultName}/secrets`
- Caller submits `name`, `value`, optional `readerGroup`.
- Core validates uniqueness + permission.
- Value is encrypted with active vault key.
- Secret row is stored with encrypted payload.
- Response returns `201`, `Location`, and `ETag`.

### Step 3 — Read
`GET /api/v1/vaults/{vaultName}/secrets/{name}`
- Core authorizes read access.
- Active vault key and payload metadata are loaded.
- Value is decrypted and returned with current `ETag`.

### Step 4 — Update / Rotate
`PUT /api/v1/vaults/{vaultName}/secrets/{name}`
- Requires `If-Match` ETag.
- Can update value, reader group, or both.
- On value change, payload is re-encrypted.
- Returns updated metadata and next `ETag`.

### Step 5 — Soft Delete
`DELETE /api/v1/vaults/{vaultName}/secrets/{name}`
- Requires `If-Match` ETag.
- Marks secret as deleted (recoverable).
- Operation is idempotent for already deleted records.

### Step 6 — Restore
`POST /api/v1/vaults/{vaultName}/secrets/{name}/restore`
- Contributor-authorized caller can clear delete flag.
- Returns restore confirmation metadata.

---

## 4. Endpoint-to-Business Mapping

```mermaid
flowchart LR
    E1[GET secrets] --> B1[ListSecretsAsync]
    E2[POST secrets] --> B2[CreateSecretAsync]
    E3[GET secret by name] --> B3[GetSecretAsync]
    E4[PUT secret by name] --> B4[UpdateSecretAsync]
    E5[DELETE secret by name] --> B5[DeleteSecretAsync]
    E6[POST restore] --> B6[RestoreSecretAsync]
    E7[GET health/live] --> Live[Liveness check]
    E8[GET health/ready] --> Ready[Readiness DB probe]

    B1 --> CQRS[CommandBus / QueryBus + pipeline]
    B2 --> CQRS
    B3 --> CQRS
    B4 --> CQRS
    B5 --> CQRS
    B6 --> CQRS
```

---

## 5. Sequence Diagram — Full Create→Read→Update→Delete→Restore Story

```mermaid
sequenceDiagram
    participant Client
    participant API as Vault.RestApi
    participant Biz as Vault.Core
    participant Data as Vault.Data
    participant Crypto as Vault.Crypto

    Client->>API: POST /secrets {name,value,readerGroup}
    API->>Biz: CreateSecretAsync(...)
    Biz->>Data: Get vault + check duplicate + get active key
    Biz->>Crypto: EncryptAsync(value,thumbprint,bindingId)
    Biz->>Data: Insert secret(ciphertext,nonce,encDEK)
    Biz-->>API: success + ETag
    API-->>Client: 201 Created + Location + ETag

    Client->>API: GET /secrets/{name}
    API->>Biz: GetSecretAsync(...)
    Biz->>Data: Load secret + active key
    Biz->>Crypto: DecryptAsync(...)
    Biz-->>API: plaintext + ETag
    API-->>Client: 200 OK

    Client->>API: PUT /secrets/{name} If-Match:etag
    API->>Biz: UpdateSecretAsync(...)
    Biz->>Data: Load secret + validate version
    Biz->>Crypto: EncryptAsync(newValue,...)
    Biz->>Data: Update secret
    Biz-->>API: updated + new ETag
    API-->>Client: 200 OK + ETag

    Client->>API: DELETE /secrets/{name} If-Match:etag
    API->>Biz: DeleteSecretAsync(...)
    Biz->>Data: SoftDelete secret
    API-->>Client: 200/204 semantic success

    Client->>API: POST /secrets/{name}/restore
    API->>Biz: RestoreSecretAsync(...)
    Biz->>Data: Clear IsDeleted
    API-->>Client: 200 OK
```

---

## 6. Health Endpoints

Base resource: `/api/v1/health`

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /api/v1/health/live` | Anonymous | Liveness — returns `200 OK` if the process is running. Used by load balancers and IIS monitors. |
| `GET /api/v1/health/ready` | Anonymous | Readiness — opens a real DB connection; returns `200 OK` if successful, `503` if the database is unavailable. |

---

## 7. Key Policy and Governance Rules

Current behavior implemented in business layer:
- Owner SID is intentionally excluded from secret read/manage actions.
- Contributor SID manages secret lifecycle.
- Reader SID gates non-contributor read access per secret.
- ETag/If-Match is mandatory for update and delete concurrency safety.

Business impact:
- enforces operational separation of duties,
- reduces accidental overwrite risk,
- supports controlled reader segmentation.

---

## 8. Cross-Cutting Quality Controls

- Guard clauses for fail-fast parameter validation.
- CQRS pipeline behaviors for validation, logging correlation, transaction coordination, audit.
- Structured logging via Serilog in API/CLI hosts with ambient `RequestId` and `UserName` properties
  pushed to `LogContext` at the entry point and stamped automatically on every log line across all layers.
- `Vault.Common.Correlation.IRequestCorrelation` / `RequestCorrelation` provide a scoped DI-carried
  correlation context; `CryptoService` injects it to surface `RequestId` in `VaultCryptoException`.
- Consistent business error-to-HTTP mapping at API boundary.

---

## 9. Current Implementation Maturity Snapshot

### Strong/Complete Area
- Secret lifecycle via REST endpoints and business orchestration is implemented and tested.

### Active Evolution Area
- `Vault.Command` now installs real certificates after successful DB transactions for both `create`
  and `testbench` operations.
- CQRS auditing is implemented with a composite sink (`LoggingAuditSink` + `AuditQueueSink`) and
  drained by `AuditDrainService` to persist events through `IAuditLogRepository`.
- `Vault.Common` hosts shared cross-cutting infrastructure: request correlation (`IRequestCorrelation`),
  audit telemetry (`AuditTelemetry`), and e-mail notification (`IEmailNotifier` / `SmtpEmailNotifier`).

---

## 10. BA + Technical Glossary (Concise)

- **Vault**: logical container of secrets with ownership/contributor policy.
- **Secret**: protected key-value item with optional reader-group targeting.
- **Vault Key**: active certificate thumbprint + binding metadata used for encrypt/decrypt.
- **ETag**: version token used for optimistic concurrency control.
- **Soft Delete**: reversible deletion marker (`IsDeleted=true`) rather than immediate physical delete.

---

## 11. Requirements Traceability (Reverse-Engineered)

### Functional
- CRUD-like secret lifecycle with restore: implemented.
- Role-aware access checks: implemented.
- Encrypted-at-rest payload handling: implemented.
- Auditable request context propagation: implemented.

### Non-Functional
- Defensive validation and predictable error mapping: implemented.
- Layer separation and testability through interfaces/DI: implemented.
- Correlation-friendly diagnostics: implemented.

---

## 12. Recommended Next Documentation/Delivery Steps

1. Freeze this specification version as baseline for UAT.
2. Add endpoint request/response examples tied to real DTO schemas.
3. Extend this integrated spec with CLI roadmap acceptance criteria (update/purge/delete completion milestones).
4. Add explicit authentication scheme specification once API auth middleware is finalized.
5. Add a dedicated bench-load runbook linking `Vault.Command testbench` and `Vault.BenchTest`.
