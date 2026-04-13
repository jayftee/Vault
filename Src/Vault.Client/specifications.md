# Vault.Client Specifications

## 1. Purpose

Vault.Client is a .NET 10 class library that provides dynamic, lazy secret resolution from Vault.RestApi using JSON configuration templates.

It exists to:
- Keep secrets out of source-controlled config payloads.
- Resolve secrets on demand at runtime instead of at build time.
- Cache secret payloads in memory with TTL-based eviction for vault-backed entries.
- Apply memory-hardening practices (pinned buffers, zeroization, single-consume semantics) for secret byte buffers.
- Offer a simple DI-first integration pattern for apps in the Vault solution.

## 2. Scope and Non-Scope

In scope:
- Parse and resolve `vault://` references in JSON templates.
- Fetch secrets from Vault.RestApi via `application/octet-stream` (byte-first, never JSON).
- Return vault-backed secrets as `SelfDestructSecret` — caller-controlled byte buffers.
- Return static template values (string, int, bool, JSON objects) as their raw runtime types.
- Cache vault-backed secrets in pinned buffers with configurable TTL.
- Integrate through Microsoft DI and Serilog-backed logging provider registration.

Out of scope (by design in this version):
- Environment prefixing of secret names.
- Background secret refresh.
- Distributed cache/state.
- Type conversion of secret bytes (caller is responsible inside `ConsumeBytes`).

## 3. URI Contract

Supported URI format:
- `vault://vault-name/secret-name/type`
- `vault://vault-name/secret-name`

The optional `/type` segment (e.g. `/string`, `/json`, `/int`, `/bool`) is **developer documentation only**. `VaultUriParser` accepts it silently and discards it. The type token is never passed to any Vault component and has no effect on runtime behavior. All vault-backed secrets are always fetched as raw bytes and returned as `SelfDestructSecret` regardless of the type hint.

## 4. GetValueAsync Return Types

`IVaultConfig.GetValueAsync(key)` returns `object?`. The returned type depends on the template value:

| Template value | Return type |
|---|---|
| `"vault://vault-name/secret-name[/type]"` | `SelfDestructSecret` |
| `"a string"` | `string` |
| `42` (integer) | `long` |
| `true` / `false` (boolean) | `bool` |
| `{ ... }` (JSON object/array) | `JsonElement` |

Callers use instance-type branching:
```csharp
var value = await config.GetValueAsync("my-key");
if (value is SelfDestructSecret secret)
{
    secret.ConsumeBytes(bytes =>
    {
        // bytes is a ReadOnlySpan<byte> — perform type conversion here.
        // The pinned buffer is zeroed immediately after this callback returns.
        var decoded = Encoding.UTF8.GetString(bytes);
        // use decoded...
    });
}
else
{
    // static value: string, long, bool, or JsonElement
}
```

## 5. High-Level Architecture

Main components:

- Folder layout:
  - `Interfaces`: `IVaultConfig`, `IVaultConfigManager`, `IVaultSecretProvider`, `ISecretCache`
  - `Models`: `VaultReference`, `VaultClientOptions`
  - `Services`: `JsonTemplateLoader`, `VaultUriParser`, `VaultConfig`, `VaultConfigManager`
  - `Caching`: `InMemorySecretCache`
  - `Security`: `VaultRestApiSecretProvider`

- `ServiceCollectionExtensions`
  - Adds Vault.Client services to DI.
  - Adds Serilog logging provider via `AddSerilog(Log.Logger, dispose: false)`.

- `VaultConfigManager` (`IVaultConfigManager`)
  - Singleton manager for loaded template wrappers.
  - Returns one `VaultConfig` instance per resolved template path.
  - Supports cache invalidation through `ClearConfigCache`.

- `JsonTemplateLoader`
  - Loads template file into immutable root key/value map (`IReadOnlyDictionary<string, JsonElement>`).
  - Requires a root JSON object.

- `VaultConfig` (`IVaultConfig`)
  - Per-template accessor.
  - Implements lazy resolution of vault-backed values.
  - Returns `SelfDestructSecret` for vault-backed entries; raw value for static entries.
  - Supports prefetch behavior to warm the cache.

- `VaultRestApiSecretProvider` (`IVaultSecretProvider`)
  - Builds `GET /api/v1/vaults/{vaultName}/secrets/{secretName}` requests.
  - Sends `Accept: application/octet-stream` — receives raw bytes, never JSON.
  - Uses Windows integrated authentication via `HttpClientHandler.UseDefaultCredentials`.
  - Reads response stream directly into a `PinnedBuffer<byte>` and wraps in `SelfDestructSecret`.
  - Retries transient HTTP failures.

- `InMemorySecretCache` (`ISecretCache`)
  - Stores vault-backed secrets as master `PinnedBuffer<byte>` entries.
  - On each cache hit for a vault-backed entry: clones master buffer bytes into a new `PinnedBuffer<byte>` and wraps in a fresh `SelfDestructSecret`. The master buffer is never handed out directly.
  - TTL-based eviction for vault-backed entries: on expiry, the master `PinnedBuffer` is disposed and zeroed.
  - Static entries (`SetStatic`) are stored as-is and never evicted — they remain for the lifetime of the `VaultConfig` instance.

- Data contracts:
  - `VaultReference` (vaultName, secretName).
  - `VaultClientOptions`.

```mermaid
classDiagram
    namespace Interfaces {
      class IVaultConfigManager {
        <<interface>>
        +GetConfig(configNameOrPath)
        +ClearConfigCache(configNameOrPath)
      }

      class IVaultConfig {
        <<interface>>
        +GetValueAsync(key) object
        +PrefetchAsync(keys)
      }

      class IVaultSecretProvider {
        <<interface>>
        +GetSecretAsync(vaultName, secretName) SelfDestructSecret
      }

      class ISecretCache {
        <<interface>>
        +TryGet(cacheKey, value) bool
        +Set(cacheKey, secret, ttl?)
        +SetStatic(cacheKey, value)
        +Remove(cacheKey)
        +Clear()
      }
    }

    namespace Models {
      class VaultReference {
        +VaultName
        +SecretName
      }

      class VaultClientOptions {
        +ConfigDirectory
        +RestApiBaseUrl
        +RetryAttempts
      }
    }

    namespace Services {
      class VaultConfigManager {
        -ConcurrentDictionary~string, VaultConfig~ _configs
        -JsonTemplateLoader _templateLoader
        -IVaultSecretProvider _secretProvider
        -ISecretCache _secretCache
        -VaultUriParser _parser
        +GetConfig(configNameOrPath)
        +ClearConfigCache(configNameOrPath)
      }

      class VaultConfig {
        -IReadOnlyDictionary~string, JsonElement~ _templateData
        -IVaultSecretProvider _secretProvider
        -ISecretCache _secretCache
        -VaultUriParser _parser
        +GetValueAsync(key) object
        +PrefetchAsync(keys)
      }

      class JsonTemplateLoader {
        +Load(filePath)
      }

      class VaultUriParser {
        +Parse(vaultUri) VaultReference
      }
    }

    namespace Caching {
      class InMemorySecretCache {
        -ConcurrentDictionary~string, CacheEntry~ _cache
        +TryGet(cacheKey, value) bool
        +Set(cacheKey, secret, ttl?)
        +SetStatic(cacheKey, value)
        +Remove(cacheKey)
        +Clear()
        +Dispose()
      }
    }

    namespace Security {
      class VaultRestApiSecretProvider {
        -VaultClientOptions _options
        -HttpClient _httpClient
        +GetSecretAsync(vaultName, secretName) SelfDestructSecret
      }
    }

    class ServiceCollectionExtensions {
      +AddVaultClient(services, configuration)
    }

    ServiceCollectionExtensions --> IVaultConfigManager : registers
    ServiceCollectionExtensions --> IVaultSecretProvider : registers
    ServiceCollectionExtensions --> ISecretCache : registers

    IVaultConfigManager <|.. VaultConfigManager
    IVaultConfig <|.. VaultConfig
    IVaultSecretProvider <|.. VaultRestApiSecretProvider
    ISecretCache <|.. InMemorySecretCache

    VaultConfigManager --> JsonTemplateLoader : uses
    VaultConfigManager --> VaultConfig : creates singleton per template path
    VaultConfig --> VaultUriParser : parses URI
    VaultConfig --> IVaultSecretProvider : fetches bytes
    VaultConfig --> ISecretCache : reads/writes cache
    VaultUriParser --> VaultReference : returns
```

## 6. Runtime Resolution Flow

For a key read from `IVaultConfig.GetValueAsync(key)`:

1. Find key in loaded template map.
2. If value is not a string URI starting with `vault://`, return static JSON value directly (string, long, bool, or JsonElement).
3. Parse URI into `VaultReference` (vaultName, secretName). Type segment is discarded.
4. Build cache key as `vaultName/secretName`.
5. Try secret cache:
   - Hit: clone master `PinnedBuffer<byte>` bytes into a new buffer and return as fresh `SelfDestructSecret`.
   - Miss (or expired): fetch `SelfDestructSecret` from Vault.RestApi via octet-stream, store master buffer in cache, return cloned `SelfDestructSecret`.
6. Return `SelfDestructSecret` to caller.

`PrefetchAsync(keys)` executes same pipeline for all requested keys concurrently to warm cache.

```mermaid
sequenceDiagram
  autonumber
  participant App as Consumer App
  participant Manager as IVaultConfigManager
  participant Config as IVaultConfig
  participant Parser as VaultUriParser
  participant Cache as ISecretCache
  participant Provider as IVaultSecretProvider
  participant API as Vault.RestApi

  App->>Manager: GetConfig("common.json.tmpl")
  Manager-->>App: VaultConfig singleton

  App->>Config: GetValueAsync("vault-key")
  Config->>Parser: Parse("vault://vault-name/secret-name/string")
  Note over Parser: type segment silently discarded
  Parser-->>Config: VaultReference(vaultName, secretName)
  Config->>Cache: TryGet("vault-name/secret-name")
  alt cache hit
    Cache-->>Config: SelfDestructSecret (cloned from master buffer)
    Config-->>App: SelfDestructSecret
  else cache miss
    Config->>Provider: GetSecretAsync(vaultName, secretName)
    Provider->>API: GET /api/v1/.../secrets/{name} [Accept: application/octet-stream]
    API-->>Provider: 200 OK (raw bytes)
    Provider-->>Config: SelfDestructSecret (PinnedBuffer)
    Config->>Cache: Set("vault-name/secret-name", secret, ttl?)
    Config-->>App: SelfDestructSecret (cloned from master buffer)
  end

  App->>App: secret.ConsumeBytes(bytes => ...) — caller converts, buffer zeroed after callback
```

## 7. Cache Behavior

| Entry type | Method | Eviction | Master buffer |
|---|---|---|---|
| Vault-backed | `Set(key, secret, ttl?)` | TTL expiry (if TTL provided) | `PinnedBuffer<byte>` — zeroed on eviction/clear/dispose |
| Static | `SetStatic(key, value)` | Never | N/A — raw object stored as-is |

On a cache hit for a vault-backed entry, a **clone** of the master buffer is returned as a fresh `SelfDestructSecret`. The master buffer is never handed out directly and is never consumed by the caller.

Vault.Client is a .NET 10 class library that provides dynamic, lazy secret resolution from Vault.RestApi using JSON configuration templates.

It exists to:
- Keep secrets out of source-controlled config payloads.
- Resolve secrets on demand at runtime instead of at build time.
- Cache secret payloads in memory for performance.
- Apply memory-hardening practices (defensive copies and zeroization) for secret byte buffers.
- Offer a simple DI-first integration pattern for apps in the Vault solution.

## 2. Scope and Non-Scope

In scope:
- Parse and resolve `vault://` references in JSON templates.
- Fetch secrets from Vault.RestApi.
- Convert secret payloads by requested type hint.
- Cache secret bytes in-process.
- Integrate through Microsoft DI and Serilog-backed logging provider registration.

Out of scope (by design in this version):
- Environment prefixing of secret names.
- Cache TTL/expiration policies.
- Background secret refresh.
- Distributed cache/state.
- Strong guarantees of secret elimination from managed memory after string materialization.

## 3. URI Contract

Supported URI format:
- `vault://vault-name/secret-name/type`
- `vault://vault-name/secret-name` (defaults to `string`)

Supported type tokens:
- `string`
- `json`
- `int`
- `float`
- `bool`

Implementation details:
- Parsed by `VaultUriParser`.
- Type token is optional.
- Unsupported types throw `FormatException`.
- Vault and secret segments are required.

## 4. High-Level Architecture

Main components:

- Folder layout:
  - `Interfaces`: `IVaultConfig`, `IVaultConfigManager`, `IVaultSecretProvider`, `ISecretCache`
  - `Enums`: `VaultValueType`
  - `Models`: `VaultReference`, `VaultClientOptions`
  - `Services`: `JsonTemplateLoader`, `VaultUriParser`, `VaultConfig`, `VaultConfigManager`
  - `Caching`: `InMemorySecretCache`
  - `Security`: `VaultRestApiSecretProvider`

- `ServiceCollectionExtensions`
  - Adds Vault.Client services to DI.
  - Adds Serilog logging provider via `AddSerilog(Log.Logger, dispose: false)`.

- `VaultConfigManager` (`IVaultConfigManager`)
  - Singleton manager for loaded template wrappers.
  - Returns one `VaultConfig` instance per resolved template path.
  - Supports cache invalidation through `ClearConfigCache`.

- `JsonTemplateLoader`
  - Loads template file into immutable root key/value map (`IReadOnlyDictionary<string, JsonElement>`).
  - Requires a root JSON object.

- `VaultConfig` (`IVaultConfig`)
  - Per-template accessor.
  - Implements lazy resolution of vault-backed values.
  - Converts values to requested runtime type.
  - Supports prefetch behavior.

- `VaultRestApiSecretProvider` (`IVaultSecretProvider`)
  - Builds `GET /api/v1/vaults/{vaultName}/secrets/{secretName}` requests.
  - Uses Windows integrated authentication via `HttpClientHandler.UseDefaultCredentials`.
  - Parses the response JSON `value` field into UTF-8 bytes.
  - Retries transient HTTP failures.

- `InMemorySecretCache` (`ISecretCache`)
  - Stores byte[] using defensive copies.
  - Returns defensive copies on read.
  - Zeroizes stored buffers on remove/clear/dispose.

- Data contracts:
  - `VaultReference` (vaultName, secretName, valueType).
  - `VaultValueType` enum.
  - `VaultClientOptions`.

```mermaid
classDiagram
    namespace Interfaces {
      class IVaultConfigManager {
        <<interface>>
        +GetConfig(configNameOrPath)
        +ClearConfigCache(configNameOrPath)
      }

      class IVaultConfig {
        <<interface>>
        +GetValueAsync~T~(key)
        +PrefetchAsync(keys)
      }

      class IVaultSecretProvider {
        <<interface>>
        +GetSecretAsync(vaultName, secretName)
      }

      class ISecretCache {
        <<interface>>
        +TryGet(cacheKey, value)
        +Set(cacheKey, value)
        +Remove(cacheKey)
        +Clear()
      }
    }

    namespace Models {
      class VaultReference {
        +VaultName
        +SecretName
        +ValueType
      }

      class VaultClientOptions {
        +ConfigDirectory
        +RestApiBaseUrl
        +RetryAttempts
      }
    }

    namespace Enums {
      class VaultValueType {
        <<enumeration>>
        String
        Json
        Int
        Float
        Bool
      }
    }

    namespace Services {
      class VaultConfigManager {
        -ConcurrentDictionary~string, VaultConfig~ _configs
        -JsonTemplateLoader _templateLoader
        -IVaultSecretProvider _secretProvider
        -ISecretCache _secretCache
        -VaultUriParser _parser
        +GetConfig(configNameOrPath)
        +ClearConfigCache(configNameOrPath)
      }

      class VaultConfig {
        -IReadOnlyDictionary~string, JsonElement~ _templateData
        -IVaultSecretProvider _secretProvider
        -ISecretCache _secretCache
        -VaultUriParser _parser
        +GetValueAsync~T~(key)
        +PrefetchAsync(keys)
      }

      class JsonTemplateLoader {
        +Load(filePath)
      }

      class VaultUriParser {
        +Parse(vaultUri)
      }
    }

    namespace Caching {
      class InMemorySecretCache {
        -ConcurrentDictionary~string, byte[]~ _cache
        +TryGet(cacheKey, value)
        +Set(cacheKey, value)
        +Remove(cacheKey)
        +Clear()
        +Dispose()
        +Zero(value)
      }
    }

    namespace Security {
      class VaultRestApiSecretProvider {
        -VaultClientOptions _options
        -HttpClient _httpClient
        +GetSecretAsync(vaultName, secretName)
      }
    }

    class ServiceCollectionExtensions {
      +AddVaultClient(services, configuration)
    }

    ServiceCollectionExtensions --> IVaultConfigManager : registers
    ServiceCollectionExtensions --> IVaultSecretProvider : registers
    ServiceCollectionExtensions --> ISecretCache : registers

    IVaultConfigManager <|.. VaultConfigManager
    IVaultConfig <|.. VaultConfig
    IVaultSecretProvider <|.. VaultRestApiSecretProvider
    ISecretCache <|.. InMemorySecretCache

    VaultConfigManager --> JsonTemplateLoader : uses
    VaultConfigManager --> VaultConfig : creates singleton per template path
    VaultConfig --> VaultUriParser : parses URI
    VaultConfig --> IVaultSecretProvider : fetches bytes
    VaultConfig --> ISecretCache : reads/writes cache
    VaultUriParser --> VaultReference : returns
```

## 5. Runtime Resolution Flow

For a key read from `IVaultConfig.GetValueAsync<T>(key)`:

1. Find key in loaded template map.
2. If value is not a string URI, return static JSON value.
3. If value starts with `vault://`, parse URI into vaultName/secretName/type.
4. Build cache key as `vaultName/secretName`.
5. Try secret cache:
   - Hit: use cached bytes.
  - Miss: fetch bytes from Vault.RestApi, store in cache.
6. Convert bytes according to type token.
7. Zero temporary byte buffers used in processing.

`PrefetchAsync(keys)` executes same pipeline for all requested keys to warm cache.

```mermaid
sequenceDiagram
  autonumber
  participant App as Consumer App
  participant Manager as Interfaces.IVaultConfigManager / Services.VaultConfigManager
  participant Config as Interfaces.IVaultConfig / Services.VaultConfig
  participant Parser as Services.VaultUriParser
  participant Cache as Interfaces.ISecretCache / Caching.InMemorySecretCache
  participant Provider as Interfaces.IVaultSecretProvider / Security.VaultRestApiSecretProvider
  participant API as Vault.RestApi

  App->>Manager: GetConfig("common.json.tmpl")
  Manager-->>App: VaultConfig singleton

  App->>Config: GetValueAsync<T>("some_key")
  alt static JSON value
    Config-->>App: return value directly
  else vault URI value
    Config->>Parser: Parse("vault://vault/secret/type")
    Parser-->>Config: VaultReference(vault, secret, type)
    Config->>Cache: TryGet("vault/secret")
    alt cache hit
      Cache-->>Config: byte[] copy
    else cache miss
      Config->>Provider: GetSecretAsync(vault, secret)
      Provider->>API: GET /api/v1/vaults/{vault}/secrets/{secret}
      API-->>Provider: { name, value, createdAt, lastUpdatedAt }
      Provider-->>Config: UTF-8 byte[]
      Config->>Cache: Set("vault/secret", bytes)
      Config->>Config: zero temporary fetch buffer
      Config->>Cache: TryGet("vault/secret")
      Cache-->>Config: byte[] copy
    end
    Config->>Config: parse bytes by type
    Config->>Config: zero temporary parse buffer
    Config-->>App: typed value
  end
```

## 6. Configuration and Options

Physical ownership after the refactor:
- `VaultClientOptions` is located in `Models`.
- Path resolution is implemented by `Services/VaultConfigManager`.
- Template loading is implemented by `Services/JsonTemplateLoader`.
- URI parsing is implemented by `Services/VaultUriParser`.

`VaultClientOptions` fields:
- `ConfigDirectory` (default: `<AppContext.BaseDirectory>/config`)
- `RestApiBaseUrl` (default: `https://localhost`)
- `RetryAttempts` (default: `3`)

DI registration:
- `services.AddVaultClient(configuration)` binds `VaultClient` section when provided.

Template path resolution rules in `VaultConfigManager`:
- Absolute or existing path: used directly.
- Otherwise: combine with `ConfigDirectory`.

## 7. Authentication Model

`VaultRestApiSecretProvider` uses Windows integrated authentication:
- Creates an `HttpClientHandler` with `UseDefaultCredentials = true`.
- Sends requests to the configured `RestApiBaseUrl`.
- Relies on IIS-hosted Vault.RestApi to authenticate the current Windows identity.
- Does not use Azure AD, Entra ID, client secrets, or managed identity flows.

Endpoint convention:
- `{RestApiBaseUrl}/api/v1/vaults/{vaultName}/secrets/{secretName}`

Important decision:
- No environment prefixing of secret names.
- Secret lookup is exactly the secret segment from URI.

```mermaid
flowchart TD
  A[VaultRestApiSecretProvider initialization] --> B[Read RestApiBaseUrl and RetryAttempts]
  B --> C[Create HttpClientHandler with UseDefaultCredentials]
  C --> D[Create HttpClient]
  D --> E[Build per-secret endpoint from vaultName and secretName]
  E --> F[GET request to Vault.RestApi]
  F --> G[Parse JSON value property as UTF-8 bytes]
```

## 8. Caching and Security Strategy

### 8.1 What is implemented

- Secrets are handled as `byte[]` in provider and cache layer.
- Cache stores defensive copy, never external buffer reference.
- Cache returns defensive copy on read.
- `InMemorySecretCache.Zero` uses `CryptographicOperations.ZeroMemory`.
- Cached buffers are zeroized when removed, cleared, or disposed.
- `VaultConfig` zeroizes temporary buffers after use.
- Logging avoids logging secret payload values.

```mermaid
flowchart TD
  A[Provider returns secret bytes] --> B[VaultConfig receives temporary secret buffer]
  B --> C[Cache Set stores defensive copy]
  C --> D[VaultConfig zeroizes temporary fetch buffer]
  D --> E[Cache TryGet returns another defensive copy]
  E --> F[VaultConfig parses to requested type]
  F --> G[VaultConfig zeroizes temporary parse buffer]
  G --> H[Typed value returned to caller]

  C --> I[On Remove/Clear/Dispose]
  I --> J[InMemorySecretCache.Zero on stored buffers]
```

### 8.2 Important limitations

- Converting to `string` creates immutable managed objects that cannot be reliably zeroized.
- Converted typed values can remain in process memory according to GC behavior.
- This library reduces exposure risk; it cannot provide absolute in-memory secrecy in managed runtime.

### 8.3 Operational guidance

- Do not log resolved secret values.
- Limit process dump access and retention in production.
- Prefer shortest practical secret lifetimes in application code.
- Call cache clear APIs when rotation or forced refresh is required.

## 9. Type Conversion Rules

When resolving vault-backed values:
- `string`: UTF-8 bytes -> string.
- `int`: parse invariant culture `int`.
- `float`: parse invariant culture `double`.
- `bool`: true if trimmed lowercase value is one of `true`, `1`, `yes`, `on`; otherwise false.
- `json`: parse bytes via `JsonDocument`, return cloned root `JsonElement`.

Static non-vault JSON values:
- String -> string.
- Number -> `long` when integer, else `double`.
- Bool -> bool.
- Object/Array -> cloned `JsonElement`.
- Null -> null.

## 10. Logging Design

- All classes receive `ILoggerFactory?`.
- When null: fallback to `NullLoggerFactory.Instance` (nullable logger pattern).
- DI extension registers Serilog provider to align with Vault solution logging conventions.

Alignment note:
- Vault.RestApi currently configures Serilog globally through `builder.Host.UseSerilog()` and `Log.Logger` in its startup path.
- Vault.Client integrates by adding Serilog logging provider in `AddVaultClient` without owning sink configuration.

## 11. Error and Retry Behavior

`VaultUriParser`:
- Invalid scheme/format/type -> argument/format exceptions.

`JsonTemplateLoader`:
- Missing file -> `FileNotFoundException`.
- Non-object root -> `FormatException`.

`VaultRestApiSecretProvider`:
- Retries transient request failures (HTTP 408, 429, >=500).
- Retries transient client failures (`HttpRequestException`, `TaskCanceledException`).
- Retries are bounded by `RetryAttempts`.
- Throws `InvalidOperationException` after attempts are exhausted.
- Throws `HttpRequestException` immediately for non-transient HTTP failures.

`VaultConfig`:
- Missing key -> `KeyNotFoundException`.
- Failed type conversion -> conversion exceptions.

## 12. How to Use

### 12.1 Register in DI

```csharp
using Vault.Client;

var services = new ServiceCollection();
services.AddVaultClient(configuration);
```

### 12.2 Resolve a config template

```csharp
var manager = provider.GetRequiredService<IVaultConfigManager>();
var config = manager.GetConfig("common.json.tmpl");
```

### 12.3 Read values

```csharp
var staticName = await config.GetValueAsync<string>("name");
var apiKey = await config.GetValueAsync<string>("api_key");
var retries = await config.GetValueAsync<int>("max_retries");
var flags = await config.GetValueAsync<System.Text.Json.JsonElement>("feature_flags");
```

### 12.4 Prefetch and cache control

```csharp
await config.PrefetchAsync(new[] { "api_key", "db_password" });
manager.ClearConfigCache("common.json.tmpl");
```

## 13. Test Coverage

`Vault.Client.Test` currently validates:
- Mirrored test folder structure for `Caching`, `Security`, and `Services`.
- URI parsing success/failure paths.
- In-memory cache defensive copy behavior.
- Cache remove and clear behavior.
- Config manager singleton behavior.
- Lazy fetch and conversion in `VaultConfig`.
- Prefetch behavior.
- DI registration path.
- Vault.RestApi provider success, retry, and non-transient failure handling.

## 14. Assumptions and Decisions Made During Generation

1. Target framework is `net10.0`.
2. URI contract uses slash-delimited type segment (`.../secret/type`) and defaults to string when omitted.
3. Environment-specific secret name prefixing is intentionally removed.
4. The library uses Microsoft logging abstractions with nullable logger factory fallback.
5. Serilog is integrated through DI provider registration; sink ownership remains with host applications.
6. Caching is enabled and persistent in-process until explicit clear/dispose (no TTL in this version).
7. Security posture is defense-in-depth with byte[] zeroization, acknowledging managed runtime limits for string values.
8. StyleCop analyzers are included at project level and inherit repository-wide config.
9. Test project currently focuses on unit tests with a stubbed HTTP transport for provider coverage.

## 15. Future Enhancements (Planned, Not Implemented)

- TTL and policy-based cache expiration.
- Per-key cache policy controls.
- Background refresh and jittered renewals.
- Additional secret providers beyond Vault.RestApi.
- Stronger integration test matrix with isolated test vault fixtures.
- Optional structured telemetry for cache hit/miss counters.
