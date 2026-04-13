# Vault.Command — Reverse-Engineered Specification

## 1. Purpose

`Vault.Command` is the console/CLI entrypoint for administrative vault lifecycle actions in non-HTTP contexts.

It provides:
- vault creation (`create`),
- vault listing (`list`),
- certificate validity listing (`validity`),
- vault metadata update (`update`),
- soft-deleted content purge (`purge`),
- vault and dependent data deletion (`delete`),
- vault key rotation (`rotate`),
- benchmark test vault creation (`testbench`),
- command parsing, dispatching, and exit code conventions.

---

## 2. Runtime Responsibilities

1. Bootstrap configuration and Serilog logging.
2. Validate top-level action token and help/usage scenarios.
3. Build DI container with Data, Crypto CertificateManager, and Business AD service.
4. Parse action arguments into DTO payloads.
5. Dispatch DTO to action-specific handler.
6. Return process exit code for automation friendliness.

---

## 3. Supported CLI Surface (Current)

### 3.1 Action Verbs Recognized by Parser
- `create`
- `update`
- `list`
- `validity`
- `purge`
- `delete`
- `rotate`
- `testbench`

### 3.2 Registered Handler Registrations
- `create` → `CreateVaultCommandHandler`
- `update` → `UpdateVaultCommandHandler`
- `list` → `ListVaultsCommandHandler`
- `validity` → `ValidityCommandHandler`
- `purge` → `PurgeVaultCommandHandler`
- `delete` → `DeleteVaultCommandHandler`
- `rotate` → `RotateVaultCommandHandler`
- `testbench` → `TestbenchVaultCommandHandler`

The dispatcher returns a `ValidationError` exit code for any verb not in the registry above.

---

## 4. Input Parsing Specification

Parser uses named argument style:
- tokens are parsed as `--Name value` pairs.
- pair count must be even.
- all keys must start with `--`.

### Create action required arguments
- `--VaultName`
- `--VaultUsage`
- `--OwnerSID`
- `--ContributorSID`

### Create action optional arguments
- `--ExportPath`

`--ExportPassword` is intentionally unsupported. Export passwords are entered interactively via masked prompts.

Vault name constraints (enforced in `CreateVaultService`):
- Length: 3–24 characters.
- Pattern: `^[a-zA-Z][a-zA-Z0-9-]*[a-zA-Z0-9]$` (Azure Key Vault naming rules — must start with a letter, end with a letter or digit, letters/digits/hyphens only, no consecutive hyphens).
- `VaultUsage` max length: 256 characters.

SID handling:
- both owner and contributor SID are normalized/validated through `IActiveDirectoryService.TryNormalizeSid`.

Other actions currently pass through DTO with raw argument list semantics based on their DTO type.

---

## 5. Create Vault Functional Flow

`CreateVaultService.RunAsync(CreateVaultDto)` behavior:
1. Validate required values and SID normalization.
2. Check vault uniqueness by name via repository.
3. Generate certificate metadata and binding id.
4. Create vault certificate and capture generated thumbprint.
5. Insert new vault row.
6. Insert active vault key row (version 1).
7. Install certificate before commit; if commit fails, attempt best-effort certificate cleanup.
8. Commit transaction.
9. Optionally export certificate to PFX after commit when `--ExportPath` is provided and masked password confirmation succeeds.
10. Emit audit event (`vault.create`) and print summary to console.
11. Return success exit code.

### Important Implementation Note
Certificate installation is intentionally performed before DB commit. If commit subsequently fails, the service removes the just-installed certificate to avoid orphaned certificate material.

---

## 6. Rotate Vault Functional Flow

`RotateVaultService.RunAsync(RotateVaultDto)` behavior:
1. Validate input (`VaultName`, optional `ExportPath`).
2. Load vault and ensure it exists and is not soft-deleted.
3. Authorize current user against vault `OwnerSid`.
4. Require typed vault-name confirmation.
5. Load active key and all active secret contexts.
6. Create and install new certificate.
7. Decrypt/re-encrypt all active secrets in-memory using old/new key material.
8. Execute atomic DB write transaction:
9. Insert new vault key record.
10. Update each secret with optimistic concurrency (`Version` must match).
11. Activate new key and deactivate old key.
12. Commit transaction.
13. Optionally export new certificate to PFX after commit using interactive masked password confirmation.
14. Remove old certificate in the same invocation after commit.
15. Write audit event (`vault.rotate`) with operational flags and key identifiers.

### Rotate atomicity and safety guarantees
- **Atomic DB state**: secret rewrites and key activation/deactivation occur in one transaction; conflicts abort with rollback.
- **Typed confirmation**: rotation is cancelled unless operator types the exact vault name.
- **Old-certificate policy**: old certificate is removed post-commit in the same invocation. If removal fails, rotation remains committed but command exits `UnexpectedError` with manual cleanup guidance.

### Rotate audit detail fields
`vault.rotate` details include:
- `Outcome`
- `RotationCommitted`
- `ExportRequested`
- `ExportCompleted`
- `OldCertificateRemoved`
- `SecretsReEncrypted`
- `OldThumbprint`
- `NewThumbprint`
- `Details`

---

## 7. List Vaults Functional Flow

`ListVaultsService.RunAsync(ListVaultsDto)` behavior:
1. Validate no arguments are supplied.
2. Query `IVaultRepository.ListAsync()`.
3. Print formatted vault details.
4. Return success even when no rows found.

---

## 8. Error and Exit Code Contract

`ExitCodes` enum centralizes process termination semantics:

| Code | Value | Meaning |
|---|---|---|
| `Success` | 0 | Operation completed successfully |
| `UnexpectedError` | 1 | Unhandled exception during execution |
| `ValidationError` | 2 | Invalid input, unsupported action, or parse error |
| `NotFound` | 3 | Named vault does not exist |
| `AuthorizationError` | 4 | Caller is not a member of the vault's owner group |
| `Cancelled` | 5 | User declined the confirmation prompt |
| `Conflict` | 6 | Vault already exists (create/testbench collision) |

This contract supports CI/CD scripts and operational runbooks.

---

## 9. Dependencies and Composition

`Program` composes:
- `Vault.Data` registration (`AddVaultData`),
- `ICertificateManager` from `Vault.Crypto`,
- `IActiveDirectoryService` from Business,
- `IRequestCorrelation` / `RequestCorrelation` from `Vault.Common` (scoped),
- parser + dispatcher + command services.

Immediately after `host.Services.CreateScope()`, `Program` seeds the scoped `RequestCorrelation` instance with a fresh `RequestId` (`Guid.NewGuid()`) and the current Windows identity name, then pushes both values to `LogContext` for the lifetime of the scope. Every log line emitted during command execution carries `[RID:{RequestId}]` and `[User:{UserName}]` automatically.

### Mermaid: Command Processing Model

```mermaid
flowchart TD
    A[CLI args] --> B[Program Main]
    B --> C{help or empty?}
    C -- yes --> U[Print usage + exit success]
    C -- no --> D[Validate action token]
    D --> E[Build Host + DI]
    E --> F[ICommandParser.TryParse]
    F -->|invalid| X[Print parse error + usage + exit validation]
    F -->|valid DTO| G[ICommandDispatcher.DispatchAsync]
    G --> H{handler registered?}
    H -- no --> Y[Print not implemented + exit validation]
    H -- yes --> I[IVaultCommandHandler.HandleAsync]
    I --> Z[Exit code]
```

---

## 10. Sequence Example — `create`

```mermaid
sequenceDiagram
    participant User as Operator
    participant App as Program
    participant Parser as CommandParser
    participant Dispatcher as CommandDispatcher
    participant Handler as CreateVaultCommandHandler
    participant Service as CreateVaultService
    participant VaultRepo as IVaultRepository
    participant KeyRepo as IVaultKeyRepository
    participant Cert as ICertificateManager

    User->>App: Vault.Command create --VaultName ...
    App->>Parser: TryParse("create", args)
    Parser-->>App: CreateVaultDto
    App->>Dispatcher: DispatchAsync(dto)
    Dispatcher->>Handler: HandleAsync(dto)
    Handler->>Service: RunAsync(dto)
    Service->>VaultRepo: GetByNameAsync
    Service->>Cert: CreateVaultCertificate(...)
    Service->>VaultRepo: CreateAsync(vault)
    Service->>KeyRepo: CreateAsync(activeKey)
    Service-->>User: console output + exit code
```

---

## 11. Operational Constraints

- Requires valid Vault DB connection string in configuration.
- Logging is file-based (`Logs/vault.command.log`) with level overrides from configuration.
- Designed for administrative execution context (operators or deployment automation).

---

## 12. Known Gaps and Forward Design Intent

- **Update scope**: `update` command intentionally updates metadata only (`VaultUsage`, `ContributorSID`) and does not rotate encryption keys.
- **Testbench fidelity**: The `testbench` action creates a vault with a real installed certificate and seeds benchmark secrets; it depends on a locally accessible certificate store and is not intended for production use.
- **Bench test lifecycle**: testbench-created assets are long-lived until removed by `purge`/`delete`; teams should use explicit cleanup after load testing.
