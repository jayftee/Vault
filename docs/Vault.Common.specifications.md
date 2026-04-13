# Vault.Common — Specification

## 1. Purpose

`Vault.Common` is a zero-dependency shared infrastructure library that provides cross-cutting
concerns used by any combination of other Vault projects without introducing undesired dependency
edges between them.

It has no references to any other Vault project. Any project in the solution may safely reference
it without creating a circular dependency.

---

## 2. Current Responsibilities

### 2.1 Request Correlation (`Vault.Common.Correlation`)

Provides a scoped, mutable correlation context that is populated once at the entry point of each
request (HTTP request in `Vault.RestApi`, single CLI invocation in `Vault.Command`) and flows
automatically to all downstream layers via Serilog's `LogContext`.

#### `IRequestCorrelation`

Read-only interface consumed by any service that needs to read the current request's identity:

| Member | Type | Description |
|---|---|---|
| `RequestId` | `string` | Unique identifier for the current request. Sourced from the `X-Correlation-ID` HTTP header when available; otherwise a new `Guid` generated at the entry point. |
| `UserName` | `string?` | Authenticated caller's username. In RestApi: `context.User.Identity.Name`. In CLI: `WindowsIdentity.GetCurrent().Name`. `null` when unavailable. |

#### `RequestCorrelation`

Mutable concrete implementation of `IRequestCorrelation`. Registered as `Scoped` in DI.
Defaults `RequestId` to a new `Guid` at construction time so it is always safe even if the
entry point omits explicit population.

---

## 2.2 Audit Telemetry (`AuditTelemetry`)

A singleton in-process counter store. All counters are thread-safe via `Interlocked`.

| Counter | Incremented by |
|---|---|
| `Reads` | `GetSecret` operations |
| `Lists` | `ListSecrets` operations |
| `Creates` | `CreateSecret` operations |
| `Updates` | `UpdateSecret` operations |
| `Deletes` | `SoftDeleteSecret` operations |
| `Restores` | `RestoreSecret` operations |
| `Dropped` | Audit queue dropped entries (queue full) |
| `FlushFailures` | Audit drain flush errors |

`StartedAtUtc` records the UTC timestamp at instance creation (service start time). All counters reset to zero on host restart.

Registered as singleton by `AddVaultCommon`. Consumers inject `AuditTelemetry` directly by concrete type.

---

## 2.3 Email Notifications (`IEmailNotifier` / `SmtpEmailNotifier`)

`IEmailNotifier` — sends plain-text operational alert e-mails:

```csharp
Task SendAsync(IEnumerable<string> recipients, string subject, string body,
               CancellationToken cancellationToken = default);
```

**Security constraint:** implementations must not include sensitive payload data — notification text only.

`SmtpEmailNotifier` (concrete singleton registered by `AddVaultCommon`):
- Sends via unauthenticated SMTP using **MailKit**.
- Reads configuration from `EmailOptions` (bound from the `Email` configuration section).
- If `SmtpHost` is not configured, the send is silently skipped (no exception).
- If the recipient list is empty, the send is silently skipped.
- All transport exceptions are caught and logged as errors — callers are never interrupted by failed alert delivery.

`EmailOptions` configuration properties:

| Property | Default | Description |
|---|---|---|
| `SmtpHost` | *(empty)* | SMTP server hostname or IP. Leave empty to disable e-mail. |
| `SmtpPort` | `25` | SMTP server port. |
| `FromAddress` | *(empty)* | Envelope From address. |
| `EnableSsl` | `true` | Uses `StartTlsWhenAvailable` when true, plain socket when false. |

---

`AddVaultCommon(services, configuration)` registers:

```csharp
services.Configure<EmailOptions>(configuration.GetSection("Email"));
services.AddSingleton<AuditTelemetry>();
services.AddSingleton<IEmailNotifier, SmtpEmailNotifier>();
```

Correlation types (`RequestCorrelation`, `IRequestCorrelation`) are **not** registered by `AddVaultCommon` — each entry point registers them individually as scoped (see section 4).

Both entry points follow the same two-registration pattern:

```csharp
services.AddScoped<RequestCorrelation>();
services.AddScoped<IRequestCorrelation>(sp => sp.GetRequiredService<RequestCorrelation>());
```

The concrete type is registered separately so the entry point (middleware / CLI startup) can
resolve `RequestCorrelation` directly to set properties, while all downstream services inject
`IRequestCorrelation` for the read-only view.

---

## 4. Entry-Point Wiring

### 4.1 Vault.RestApi — Correlation Middleware

Runs between `UseAuthentication()` and `UseAuthorization()` so the Windows principal is already
resolved before `UserName` is read.

```
HTTP request arrives
  → UseAuthentication()          (Windows principal established by IIS)
  → Correlation middleware       (reads/generates RequestId, reads UserName)
      ├── populates RequestCorrelation (scoped DI)
      ├── echoes X-Correlation-ID response header
      └── pushes RequestId + UserName to Serilog LogContext
  → UseAuthorization()
  → Endpoint handler
```

### 4.2 Vault.Command — CLI Startup

Executed immediately after `CreateScope()`, before command dispatch:

```
scope created
  → resolve RequestCorrelation
  → set RequestId = Guid.NewGuid()
  → set UserName  = WindowsIdentity.GetCurrent().Name
  → LogContext.PushProperty("RequestId", ...) [using var — alive for entire invocation]
  → LogContext.PushProperty("UserName",  ...) [using var — alive for entire invocation]
  → command dispatch
```

---

## 5. Serilog Integration

Both hosts use `Enrich.FromLogContext()` in their Serilog pipeline configuration. Once
`RequestId` and `UserName` are pushed to `LogContext`, every log entry written anywhere in the
call chain — Business, Crypto, Data — carries those properties automatically without any of
those layers needing to import or reference `Vault.Common`.

Log output template (both hosts, Console and File sinks):

```
{Timestamp:yyyy-MM-dd HH:mm:ss.fff zzz} [{Level:u3}] [RID:{RequestId}] [User:{UserName}] {Message:lj}{NewLine}{Exception}
```

---

## 6. Flow Diagram

```mermaid
flowchart TD
    RE[Vault.RestApi<br/>Correlation Middleware] --> RC[RequestCorrelation<br/>scoped DI]
    CLI[Vault.Command<br/>CLI Startup] --> RC

    RC -->|IRequestCorrelation| CS[CryptoService<br/>or any service<br/>that needs RequestId]

    RE --> LC[Serilog LogContext<br/>PushProperty RequestId + UserName]
    CLI --> LC

    LC -->|automatic| BL[Vault.Core logs]
    LC -->|automatic| CL[Vault.Crypto logs]
    LC -->|automatic| DL[Vault.Data logs]

    AVB[AddVaultCommon] --> AT[AuditTelemetry<br/>singleton]
    AVB --> EN[SmtpEmailNotifier<br/>singleton]
    EN -->|reads| EO[EmailOptions<br/>"Email" config section]
    AT -->|consumed by| AP[AuditDrainService<br/>Vault.Core]
```

---

## 7. Design Constraints

- `Vault.Common` must **never** reference any other Vault project.
- Types added here must be genuinely cross-cutting — if a type is only used in one project,
  it stays in that project.
- Current residents: Correlation (`IRequestCorrelation` / `RequestCorrelation`), audit telemetry (`AuditTelemetry`), and e-mail notification (`IEmailNotifier` / `SmtpEmailNotifier` / `EmailOptions`). Future candidates must meet the same bar: used by two or more projects with no better natural home.
