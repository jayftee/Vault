# Vault.Crypto — Reverse-Engineered Specification

## 1. Purpose

`Vault.Crypto` provides certificate-based encryption and decryption primitives used by higher layers to protect secret values at rest.

Core capabilities:
- create and manage Vault certificates,
- encrypt/decrypt payloads using hybrid cryptography,
- enforce certificate binding id checks,
- limit cryptographic attack surfaces with size checks and memory hygiene.

---

## 2. Public Interfaces

### `ICryptoService`
- `EncryptAsync(plaintext: byte[], thumbprint, certificateBindingId: Guid, ...)` — **takes ownership of `plaintext` buffer; the buffer is zeroed immediately after encryption regardless of success or failure. Callers must not read from the array after the call returns.**
- `DecryptAsync(EncryptedPayload, ...)`
- `DecryptAsync(thumbprint, certificateBindingId: Guid, encryptedDek, nonce, ciphertext, ...)`
- `InvalidateKeyCache(thumbprint)`
- `Dispose()` / `DisposeAsync()` (implements `IDisposable` and `IAsyncDisposable`)

### `ICertificateManager`
- create, install, export/import, validate, remove certificates,
- list Vault certificates,
- identify vault certificates and extract vault name.

---

## 3. Cryptographic Model

The implementation follows a hybrid design:
1. Generate random DEK (data encryption key).
2. Encrypt plaintext with AES-GCM using DEK + nonce.
3. Encrypt DEK with RSA public key from certificate.
4. Persist ciphertext + nonce + encrypted DEK + thumbprint + binding id reference.

Decryption performs reverse steps with RSA private key + AES-GCM.

### Mermaid: Hybrid Encryption Model

```mermaid
flowchart LR
    P[Plaintext] --> A[AES-GCM Encrypt with DEK + Nonce + AAD]
    A --> C[Ciphertext]

    D[Random DEK] --> A
    D --> R[RSA Encrypt with Cert Public Key]
    R --> E[Encrypted DEK]

    T2[Thumbprint] --> AAD
    B2[BindingId] --> AAD
    AAD["{thumbprint}:{bindingId}" UTF-8] --> A

    subgraph Stored Payload
      C
      N[Nonce]
      E
      T[Thumbprint]
      B[BindingId]
    end

    note1[AAD is derived at runtime — never stored]
```

> **VH-006 / DD-002:** `{normalizedThumbprint}:{certificateBindingId}` is bound as AES-GCM Additional Authenticated Data on every encrypt and decrypt call. This cryptographically ties the GCM authentication tag to the metadata fields stored alongside the ciphertext. A metadata substitution attack will cause GCM tag verification to fail immediately. The AAD is never stored — it is re-derived from fields already present in `EncryptedPayload`.

---

## 4. Security Controls Implemented

### 4.1 Input and Size Validation
- Maximum plaintext size: 100 KB.
- Maximum ciphertext size bounded (including AEAD tag).
- Maximum encrypted DEK size bounded for RSA-4096 upper limit.
- Nonce size is strictly validated against AES-GCM expected length.

### 4.2 Certificate Binding Enforcement
- Encrypt/decrypt APIs include `certificateBindingId`.
- Certificate helper logic validates binding id extension to prevent misuse of wrong/rogue certificates.

### 4.3 Certificate Validation and Identification
`CertificateManager` adds and checks:
- custom Vault OID extension,
- key usage flags for encryption purpose,
- subject conventions (`CN=Vault: ...`),
- optional SAN entries,
- validity period constraints.

### 4.4 Key Material Handling
- DEK zeroization after use.
- Self-destruct secret wrapper (`SelfDestructSecret`, located in `Vault.Common.Security`) to reduce secret lifetime in memory.
- Cache invalidation and periodic expiration for RSA key cache.

### 4.5 Revocation Policy
- Revocation check is configurable and enabled by default for production-oriented behavior.

---

## 5. Certificate Lifecycle Behavior

`CreateVaultCertificate` enforces:
- Vault name and DN field validation,
- key size whitelist: 2048 / 3072 / 4096 bits,
- validity period bounds,
- optional exportable key flag with warning logs.

Supports:
- install to `LocalMachine` cert store,
- PFX export/import,
- listing Vault certificates with max result controls to reduce abuse risk.

---

## 6. Caching and Performance Strategy

`CryptoService` caches RSA key pairs keyed by normalized thumbprint.

Characteristics:
- thread-safe concurrent dictionary,
- periodic expiration loop via `PeriodicTimer`,
- configurable cache TTL with bounds,
- per-operation acquisition references to avoid disposal races.

Goal:
- reduce expensive certificate store lookups and RSA handle recreation under load.

### 6.1 Positive Cache Capacity Limit (VH-009)

The positive RSA key cache is bounded at **5,000 entries** (`CertificateKeyCache.DefaultMaxPositiveCacheEntries`).

**Deployment rationale:** The known production deployment profile is 300+ applications across 4 environments (DEV, SIT, UAT, PROD), yielding roughly 1,200 active vault certificates at baseline and up to approximately 4,000 under full expansion. The 5,000 ceiling provides headroom above that maximum without allowing unbounded growth.

**Memory ceiling:** Each cached entry holds a CNG RSA-4096 handle (~4 KB unmanaged). At the cap, unmanaged memory consumed by the cache is approximately 20 MB.

**Behaviour at cap:** When the positive cache is full, a request for a certificate thumb-print not already cached is rejected immediately with a `VaultCryptoException`. Entries that are already cached continue to be served normally. This matches the existing negative-cache rejection pattern.

**Negative cache cap:** The negative (lookup-failure) cache is separately bounded at 10,000 entries to limit memory consumption from repeated lookups of non-existent certificates.

> Do not flag the 5,000 constant as a magic number or security finding in future code reviews. The value is intentional and derived from the production deployment profile above.

---

## 7. Error Signaling

Sensitive failures use `Vault.Crypto.Exceptions.VaultCryptoException` with correlation identifiers to avoid leaking internal cryptographic detail while preserving diagnosability in logs.

`VaultCryptoException` contract:
- single public constructor: `VaultCryptoException(string correlationId)`,
- generic public message only,
- `CorrelationId` is exposed for support correlation,
- no inner-exception constructor or public metadata channel for internal exception details.

### Correlation ID sourcing

`CryptoService` accepts an optional `IRequestCorrelation?` (from `Vault.Common`) at construction time.

- When present, every `VaultCryptoException` carries `IRequestCorrelation.RequestId` as its correlation ID, making the exception directly traceable to the ambient request in structured logs without any additional cross-referencing.
- When absent (default), a fresh `Guid.NewGuid()` is minted per exception — the pre-existing behaviour.

Because `CryptoService` is registered as a singleton in DI, the `IRequestCorrelation` parameter defaults to `null` in both the `Vault.Core` and `Vault.Command` composition roots. If `CryptoService` is ever moved to a scoped lifetime, the scoped `RequestCorrelation` instance can be passed directly and all exceptions within that request will share its `RequestId`.

---

## 8. Sequence Example — Encrypt

```mermaid
sequenceDiagram
    participant Caller as Business Layer
    participant Crypto as CryptoService
    participant Cache as RSA Cache
    participant Cert as Certificate Store
    participant AES as AesGcmHelper

    Caller->>Crypto: EncryptAsync(plaintext,thumbprint,bindingId)
    Crypto->>Crypto: validate plaintext size
    Crypto->>Cache: GetOrAdd(normalizedThumbprint)
    alt cache miss
      Cache->>Cert: load certificate + RSA keys
    end
    Crypto->>AES: GenerateDek()
    Crypto->>AES: GenerateNonce()
    Crypto->>Crypto: build AAD = "{thumbprint}:{bindingId}" UTF-8
    Crypto->>AES: EncryptWithNonce(plaintext, DEK, nonce, aad)
    AES-->>Crypto: ciphertext
    Crypto->>Crypto: RSA public encrypt(DEK)
    Crypto->>Crypto: zero DEK + zero plaintext buffer
    Crypto-->>Caller: EncryptedPayload(ciphertext, nonce, encryptedDek, thumbprint, bindingId)
```

---

## 9. Sequence Example — Decrypt

```mermaid
sequenceDiagram
    participant Caller as Business Layer
    participant Crypto as CryptoService
    participant Cache as RSA Cache
    participant Cert as Certificate Store
    participant AES as AesGcmHelper

    Caller->>Crypto: DecryptAsync(thumbprint,bindingId,encDek,nonce,ciphertext)
    Crypto->>Crypto: validate sizes + nonce
    Crypto->>Cache: GetOrAdd(normalizedThumbprint)
    alt cache miss
      Cache->>Cert: load certificate + RSA keys
    end
    Crypto->>Crypto: RSA private decrypt(encDek) => DEK
    Crypto->>Crypto: build AAD = "{thumbprint}:{bindingId}" UTF-8
    Crypto->>AES: Decrypt(ciphertext, nonce, DEK, aad)
    AES-->>Crypto: plaintext bytes (GCM tag + AAD verified)
    Crypto->>Crypto: zero DEK
    Crypto-->>Caller: SelfDestructSecret
```

---

## 10. Sequence Example — Create Certificate

```mermaid
sequenceDiagram
    participant Admin as Caller (CLI/Setup)
    participant CM as CertificateManager
    participant RSA as RSA Provider
    participant Req as CertificateRequest
    participant Store as LocalMachine X509Store

    Admin->>CM: CreateVaultCertificate(options)
    CM->>CM: validate vault name + DN fields + key size + validity
    CM->>RSA: Create(options.KeySizeInBits)
    CM->>Req: build subject + extensions (KU, EKU, BindingId, SAN, constraints)
    Req-->>CM: CreateSelfSigned(notBefore, notAfter)
    alt MarkKeyAsExportable
      CM->>CM: export/reimport with Exportable flags
    else Non-exportable
      CM->>CM: export/reimport with machine persisted flags
    end
    CM-->>Admin: VaultCertificateResult(certificate, thumbprint, bindingId, validity)

    opt Installation step
      Admin->>CM: InstallCertificate(certificate)
      CM->>Store: Open(ReadWrite) + Add(certificate)
      Store-->>CM: Installed
    end
```

---

## 11. Integration Contract with Other Projects

Primary consumer is `Vault.Core` via `ISecretCryptoService` adapter, which passes:
- active vault key thumbprint,
- active key binding id,
- secret payload parts.

This keeps crypto details encapsulated while preserving strict key-binding semantics.

---

## 12. Operational Notes

- Certificate operations target `LocalMachine` store and require host permissions appropriate for certificate management.
- Exportable private keys are supported but explicitly logged as higher risk.
- Logging is integrated via `ILoggerFactory`, defaulting safely when not provided.
- `IRequestCorrelation` (from `Vault.Common`) is an optional constructor parameter. When null (the default in all current DI registrations), exception correlation IDs are freshly generated GUIDs. No `Vault.Common` types are required at runtime unless a caller explicitly provides the dependency.

---

## 13. Accepted Risks

This section documents security risks that have been deliberately accepted, with rationale. Each entry was reviewed as part of a formal security audit. Do not flag these in future scans without first reading the rationale below.

### By Design — API / Architectural Constraints

#### AR-001 — SelfDestructSecret Consumer Can Copy Bytes (VH-003)
- **File:** `Vault.Common/Security/SelfDestructSecret.cs` — `ConsumeBytes`
- **Risk:** The `Action<ReadOnlySpan<byte>>` callback receives a direct view of the pinned plaintext buffer. Nothing prevents the caller from calling `span.ToArray()`, creating an unzeroed copy on the managed heap and defeating the self-destruct guarantee.
- **Rationale:** `ReadOnlySpan<byte>` is the strongest non-copyable type the C# type system provides at this boundary. The library cannot enforce caller intent beyond what the type system allows. Callers are trusted internal consumers (e.g., `Vault.Core`). The self-destruct mechanism provides best-effort memory hygiene, not an enforceable security boundary against a malicious caller who already has execution in-process.

#### AR-002 — CertificateBindingId Stored in Plaintext Alongside Ciphertext (VH-023)
- **File:** `EncryptedPayload.cs` — `CertificateBindingId` property
- **Risk:** The binding ID is readable from any serialised payload, which is also the information needed to forge a matching certificate (combined with VH-022).
- **Rationale:** The binding ID is a decryption lookup key — it must be readable without the private key. Encrypting it would create a circular dependency. It is not a secret; it identifies *which* certificate to use, not the key material itself. Callers must not treat it as a confidentiality boundary.

#### AR-003 — No Rate Limiting on Cryptographic Operations (VH-013)
- **File:** `CryptoService.cs` — `EncryptAsync` / `DecryptAsync`
- **Risk:** Unlimited concurrent RSA operations could exhaust CPU.
- **Rationale:** Rate limiting is a cross-cutting infrastructure concern owned by the caller (API gateway, middleware, host throttling). A library must not impose concurrency policy on its consumers. The host application is responsible for protecting the CPU.

#### AR-004 — Different Exception Types for Management vs. Data Plane (IL-006)
- **Files:** `CertificateManager.cs` (throws `CryptographicException`), `CryptoService.cs` (throws `VaultCryptoException`)
- **Risk:** Exception type reveals which subsystem failed.
- **Rationale:** The two planes intentionally have different contracts. `CertificateManager` is an admin API consumed by trusted operators; leaking subsystem identity to that audience is harmless. `CryptoService` wraps all errors in opaque `VaultCryptoException` for the untrusted data plane. Standardising on `VaultCryptoException` everywhere would couple the management plane to crypto internals unnecessarily.

#### AR-005 — Validation Error Messages Reveal Parameter Constraints (IL-012)
- **Files:** `CertificateManager.cs`, `CryptoService.cs` — `ArgumentException` messages
- **Risk:** Messages such as "at least 12 characters" or "2048, 3072, or 4096" reveal internal validation rules.
- **Rationale:** These are developer-facing APIs consumed at integration time. Constraint values (key sizes, password lengths) are not secrets — they are documented requirements. Obfuscating them would harm DX without security benefit.

---

### Platform Limitations — .NET / OS Constraints

#### AR-006 — Modulo Bias in Transient PFX Password Generation (VH-007 / IL-011)
- **File:** `CertificateManager.cs` — `GenerateTransientPfxPassword`
- **Risk:** `randomBytes[i] % 72` introduces a per-character bias of ~0.005 bits (~0.2 bits total over 32 characters) against a ~197-bit entropy baseline.
- **Rationale:** No practical attack exists at this entropy level. The password is single-use, generated in memory, never stored or transmitted, and zeroed immediately after PFX re-import. Rejection-sampling would add code complexity with no meaningful security benefit in context.

#### AR-007 — Transient PFX Password May Be Copied Internally by .NET Runtime (IL-003)
- **File:** `CertificateManager.cs` — `ReimportWithFlags` → `X509CertificateLoader.LoadPkcs12`
- **Risk:** `LoadPkcs12` may create an internal managed string copy of the `char[]` password within the .NET runtime. That copy is unzeroable.
- **Rationale:** The explicit `new string(transientPassword)` that was the original finding has been removed. The residual is .NET runtime-internal behaviour that cannot be controlled from library code. The password is random, single-use, and short-lived. This is a known .NET platform limitation documented across the ecosystem.

#### AR-008 — PFX Export/Import API Accepts `string` Password (IL-004)
- **Files:** `ICertificateManager.cs`, `CertificateManager.cs` — `ExportCertificateToPfx`, `ImportCertificateFromPfx`
- **Risk:** `string` parameters cannot be zeroed from managed code.
- **Rationale:** PFX export/import are admin-only operations. The caller chooses the password and is responsible for its lifecycle. Switching to `ReadOnlySpan<char>` or `char[]` would break compatibility and offer limited practical benefit for infrequent admin operations.

#### AR-009 — RSA Key Material May Persist in Native Memory After Dispose (IL-010)
- **File:** `CryptoService.cs`, `CachedRsaPair.cs` — RSA handle disposal
- **Risk:** `RSA.Dispose()` releases the CNG/OpenSSL handle, but native memory containing key material may not be explicitly zeroed before the OS reclaims it.
- **Rationale:** The .NET `RSA` abstraction does not expose a zeroing API over the native handle. This is a known platform limitation; CNG on Windows does zero key storage on handle release, but this is not guaranteed cross-platform by the API contract.

#### AR-010 — Stack Traces Reveal Internal Class and Method Names (IL-013)
- **File:** All — standard .NET exception stack traces
- **Risk:** `VaultCryptoException` stack traces expose internal class names and method signatures to callers who catch and inspect exceptions.
- **Rationale:** Standard .NET behaviour; cannot be suppressed at the library level without impacting debuggability. The host application or API middleware layer is responsible for stripping stack traces from production HTTP responses (e.g., `app.UseExceptionHandler`).

---

### Security Architecture Decisions

#### AR-011 — ConsumeBytes Holds Lock During Consumer Callback (VH-016)
- **File:** `Vault.Common/Security/SelfDestructSecret.cs` — `ConsumeBytes`
- **Risk:** The consumer callback executes while `_lock` is held. A blocking callback could delay `Dispose()` and memory zeroing.
- **Rationale:** The consumer parameter type is `Action<ReadOnlySpan<byte>>`. `ReadOnlySpan<byte>` is a ref-struct — it cannot cross an `await` boundary, cannot be captured in a closure, and cannot be passed to `Task.Run`. The type system makes async and I/O-blocking consumers structurally impossible. The worst-case callback is synchronous CPU-bound work, which is bounded by definition.

#### AR-012 — Self-Signed Certificates Accepted (UntrustedRoot) in Chain Validation (VH-022)
- **File:** `CryptoService.cs` — `ValidateCertificateChain`
- **Risk:** Any entity with local administrator access to the certificate store can install a forged Vault certificate and potentially extract secrets.
- **Rationale:** Certificate store write access requires local administrator privilege on Windows. An attacker with that privilege already has complete system access (private keys, process injection, binary modification). Vault is not the weakest link. Requiring a CA chain would break the self-signed, air-gapped, no-PKI deployment model this library is designed for. All other non-`UntrustedRoot` chain errors remain critical failures.

#### AR-013 — Negative Cache Timing Side Channel (IL-008)
- **File:** `CertificateKeyCache.cs`
- **Risk:** Cached negative lookups return faster than uncached ones, revealing whether a thumbprint was recently looked up.
- **Rationale:** Thumbprints are not secrets — an attacker must possess the corresponding private key to do anything useful with one. Removing the negative cache would re-open the CPU-exhaustion DoS vector the cache was introduced to prevent. The information disclosed has no practical attack value.

#### AR-014 — Validation Failure Logs Reveal Specific Failure Reason (IL-014)
- **File:** `CertificateManager.cs` — `ValidateCertificateInternal`
- **Risk:** Distinct log messages per failure type (validity period vs. key size vs. OID mismatch) help an attacker tune a forged certificate if they have log access.
- **Rationale:** Log access requires infrastructure-level access, which is a separate security boundary from the library. Operational teams need distinct failure reasons to diagnose certificate configuration issues. Log access should be restricted at the infrastructure level (log aggregator ACLs, SIEM access controls).
