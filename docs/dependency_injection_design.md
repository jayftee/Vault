# Dependency Injection Design - Vault Solution

## Purpose

This document captures the current implemented DI topology across Vault entry points and shared libraries.
It replaces the older backlog-style design notes that were accurate during incremental rollout.

---

## Design Principles

1. Entry points (`Vault.RestApi`, `Vault.Command`) own composition roots.
2. Business logic depends on abstractions, not concrete repository or transport types.
3. Data access uses `ISqlConnectionFactory` and short-lived SQL connections.
4. Logging is available through `ILoggerFactory`; nullable factory fallback uses `NullLoggerFactory.Instance` where needed.
5. Request correlation is scoped and populated once at the edge.
6. Cross-cutting concerns (validation, correlation logging, transaction, audit) are applied through CQRS pipeline behaviors in `Vault.Core`.

---

## Composition Roots

## `Vault.RestApi`

Registers:
- Authentication: `AddAuthentication(IISDefaults.AuthenticationScheme)`
- Authorization: `AddAuthorization()`
- OpenAPI/Scalar (development)
- Logging: `AddLogging()`
- Data: `AddVaultData(configuration)`
- `Configure<CryptoServiceOptions>` from `Vault:Crypto` configuration section
- Common: `AddVaultCommon(configuration)`
- Business: `AddVaultBusiness(configuration)`
- Correlation:
  - `RequestCorrelation` as scoped
  - `IRequestCorrelation` mapped to scoped `RequestCorrelation`
- Endpoint handlers (transient):
  `ListSecretsHandler`, `CreateSecretHandler`, `GetSecretHandler`, `UpdateSecretHandler`, `DeleteSecretHandler`, `RestoreSecretHandler`, `HealthStatusHandler`

Pipeline order:
1. `UseHttpsRedirection`
2. Security headers middleware
3. `UseAuthentication`
4. Correlation middleware (sets `RequestCorrelation`, echoes `X-Correlation-ID`, pushes Serilog properties)
5. `UseAuthorization`
6. Route mapping

## `Vault.Command`

Registers:
- Logging: `AddLogging()` + `ILoggerFactory` backed by Serilog
- Data: `AddVaultData(configuration)`
- `Configure<CryptoServiceOptions>` from `Vault:Crypto` configuration section
- Crypto (singleton): `ICertificateManager` → `CertificateManager`, `ICryptoService` → `CryptoService`, `ISecretCryptoService` → `SecretCryptoService`
- Core identity support (singleton): `IActiveDirectoryService` → `ActiveDirectoryService`
- Owner authorization helper (singleton): `IOwnerGroupChecker` → `WindowsOwnerGroupChecker`
- CQRS transaction + audit contracts (scoped):
  - `ITransactionCoordinator` → `SqlTransactionCoordinator`
  - `IAuditSink` → `CliAuditSink`
- Parser (singleton): `ICommandParser` → `CommandParser`
- Vault action services (scoped): `ICreateVaultService`, `IListVaultsService`, `IUpdateVaultService`, `IPurgeVaultService`, `IDeleteVaultService`, `ITestbenchVaultService`
- Vault command handlers (scoped, multi-registered as `IVaultCommandHandler`): Create, List, Update, Purge, Delete, Testbench
- Dispatcher (scoped): `ICommandDispatcher` → `CommandDispatcher`
- Correlation:
  - `RequestCorrelation` as scoped
  - `IRequestCorrelation` mapped to scoped `RequestCorrelation`

At invocation start, the CLI scope seeds `RequestCorrelation` with a fresh request id and current Windows user, then pushes both values to Serilog `LogContext`.

---

## Module Registrations

## `Vault.Data` (`AddVaultData`)

- Validates `ConnectionStrings:VaultDatabase`.
- Registers:
  - `ISqlConnectionFactory` (singleton)
  - `IDbSession` → `SqlDbSession` (scoped)
  - repositories (`ISecretRepository`, `IVaultRepository`, `IVaultKeyRepository`, `IAuditLogRepository`) as scoped

## `Vault.Core` (`AddVaultBusiness`)

Registers singleton business services:
- `IActiveDirectoryService`
- `IIdentityContextService`
- `IAuthorizationService`
- `IClock`
- `IConcurrencyService`
- `IGroupSidLookup`
- `IReaderGroupResolver`
- `ICryptoService`
- `ISecretCryptoService`

Registers CQRS infrastructure:
- `ICommandBus`, `IQueryBus` (scoped)
- Command/query handlers (scoped)
- Pipeline behaviors (scoped, ordered):
  1. Correlation logging
  2. Validation
  3. Transaction
  4. Audit

Registers audit queueing/persistence:
- bounded `Channel<AuditEntry>` (singleton)
- `LoggingAuditSink` + `AuditQueueSink`
- composite `IAuditSink`
- background `AuditDrainService`

Registers facade:
- `ISecretsService` -> `SecretsApplicationService` (scoped)

---

## Logging Pattern

Where factory fan-out is required, constructors use:

```csharp
_loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
_logger = _loggerFactory.CreateLogger<ConcreteType>();
```

Classes that only need one logger may inject `ILogger<T>` directly.

---

## Authorization Boundaries

- REST secret data operations (list/read/create/update/delete/restore) are authorized in `Vault.Core` with contributor/reader policy.
- Owner SID is intentionally excluded from secret data operations in business policy.
- CLI vault governance operations (`update`, `purge`, `delete`) enforce owner-group membership via `IOwnerGroupChecker`.

---

## Current State

- Status: Implemented
- Last reviewed: 2026-03-15
- Canonical references:
  - `Src/Vault.RestApi/Program.cs`
  - `Src/Vault.Core/Extensions/ServiceCollectionExtensions.cs`
  - `Src/Vault.Data/Extensions/ServiceCollectionExtensions.cs`
  - `Src/Vault.Command/Program.cs`
