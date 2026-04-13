# Design Decisions - Vault Cryptographic Library

This document captures the key design decisions made during the development of the Vault cryptographic library. Each decision is numbered uniquely and organized by project area.

**Last Updated:** March 15, 2026  
**Status:** v1.0

---

## 📋 Table of Contents

1. [Vault.Crypto Library - Core Cryptography](#vaultcrypto-library---core-cryptography)
2. [Vault.Crypto Library - Memory Security](#vaultcrypto-library---memory-security)
3. [Vault.Crypto Library - Concurrency & Threading](#vaultcrypto-library---concurrency--threading)
4. [Vault.Crypto Library - Certificate Management](#vaultcrypto-library---certificate-management)
5. [Vault.Crypto Library - Error Handling](#vaultcrypto-library---error-handling)
6. [Vault.Crypto Library - Configuration & Operations](#vaultcrypto-library---configuration--operations)
7. [Vault.Crypto Library - API Design](#vaultcrypto-library---api-design)

---

## Vault.Crypto Library - Core Cryptography

### DD-001: Envelope Encryption Pattern (RSA + AES-GCM)

**Decision:** Use envelope encryption with RSA-OAEP for DEK encryption and AES-256-GCM for data encryption.

**Rationale:**
- **Hybrid approach:** Combines asymmetric (RSA) and symmetric (AES) encryption benefits
- **Performance:** Symmetric encryption is fast for large payloads
- **Key management:** Asymmetric encryption simplifies key distribution
- **Industry standard:** Used by AWS KMS, Google Cloud KMS, Azure Key Vault

**Implementation:**
- RSA-OAEP-SHA256 for encrypting 32-byte DEK (Data Encryption Key)
- AES-256-GCM for encrypting actual plaintext with DEK
- Each payload gets a unique randomly-generated DEK

**References:**
- `CryptoService.EncryptAsync()` - [CryptoService.cs](Src/Vault.Crypto/Services/CryptoService.cs)
- `AesGcmHelper.Encrypt()` - [AesGcmHelper.cs](Src/Vault.Crypto/Services/AesGcmHelper.cs)

---

### DD-002: AAD Binding in AES-GCM (VH-006 Fix)

**Decision:** Bind `{thumbprint}:{certificateBindingId}` as Additional Authenticated Data (AAD) in every AES-GCM encrypt and decrypt call.

**Rationale (supersedes original no-AAD decision):**
The original decision not to use AAD was made on key-rotation-efficiency grounds. VH-006 (offensive audit, 2026-03-01) identified this as a cryptographic weakness: the GCM authentication tag did not cover the thumbprint or binding ID stored alongside the ciphertext, so a metadata substitution attack could not be detected by the tag alone. Existing mitigations (RSA unwrap failure, constant-time binding ID check) provide defence-in-depth, but a second verification layer is cheap and the severity warrants it.

**AAD format:** `{normalizedThumbprint}:{certificateBindingId}` — UTF-8 encoded, produced by both encryptor and decryptor from the same inputs, never stored on disk.

**Key rotation implication:** Because AAD covers the thumbprint, a certificate rotation now requires a full re-encryption of the payload (decrypt with old cert → encrypt with new cert), not merely a DEK re-wrap. This is a deliberate trade-off accepted at the time of the VH-006 fix:
- Rotation is an infrequent administrative operation.
- The security improvement (GCM tag cryptographically binding metadata to ciphertext) outweighs the operational cost.
- A DEK-only re-wrap path can be added later if bulk rotation performance becomes a concern, but it would need to produce a fresh ciphertext with updated AAD, not skip AAD.

**Impact:**
- Decryption fails immediately if thumbprint or binding ID in the payload do not match what was present at encrypt time — caught by GCM tag verification before RSA or binding-ID checks run.
- No stored data change required: AAD is derived from fields already present in `EncryptedPayload`.
- Existing payloads encrypted before this change cannot be decrypted with the new code; a migration decrypt-then-re-encrypt step is required on upgrade.

**References:**
- VH-006 offensive audit finding
- `AesGcmHelper.Encrypt()` / `EncryptWithNonce()` / `Decrypt()` — `associatedData` parameter
- `CryptoService.EncryptAsync()` / `DecryptAsync()` — AAD construction
- `AesGcmHelperTests.RoundTrip_WithMatchingAAD_Succeeds`
- `AesGcmHelperTests.Decrypt_WithMismatchedAAD_ThrowsAuthenticationTagMismatchException`

---

### DD-003: Fully Random Nonce Generation

**Decision:** Use fully random 12-byte nonces for each AES-GCM encryption operation. No operation counter or tracking mechanisms.

**Rationale:**
- **Maximum security:** Fully random nonces eliminate all predictability and pattern detection
  - No sequential patterns an attacker can observe
  - No relationship between consecutive operations
  - Cryptographically independent nonces
- **Birthday paradox safety:** With 96-bit random nonces:
  - ~50% collision probability only after 2^48 operations (~281 trillion)
  - At 1 billion operations: collision probability ~1.9×10⁻¹⁰ (negligible)
  - At 10 billion operations: collision probability ~1.9×10⁻⁸ (still negligible)
- **Cache expiration adds safety layer:** Default 60-minute cache expiration means fresh random seed for each cache load
  - Practically impossible to reach billions of operations within cache lifetime
  - Average use case: hundreds to thousands of operations per cache lifetime
- **Simplicity:** No arbitrary limits, no counter management, no false security boundaries
- **Industry precedent:** Recommended approach per NIST SP 800-38D for high-security applications

**Implementation:**
- `CachedRsaPair.GenerateNonce()` uses `RandomNumberGenerator.Fill()` for fully random 12 bytes
- No operation counting or tracking
- Relies on cryptographic properties of random nonce generation

**Previous Design (Deprecated):**
- Earlier design considered 8-byte random prefix + 4-byte counter
- Briefly implemented operation counter with arbitrary limits (1B soft, 4B hard)
- Removed as unnecessary complexity - random nonces are sufficient

**References:**
- NIST SP 800-38D: Recommends random nonces when possible
- `CachedRsaPair.GenerateNonce()` - [CachedRsaPair.cs](Src/Vault.Crypto/Models/CachedRsaPair.cs#L58-L70)
- Birthday paradox: collision risk = 1 - e^(-n²/2m) where m=2^96

---

### DD-004: AES-GCM Cryptographic Parameters

**Decision:** Use fixed cryptographic parameters as public constants.

**Parameters:**
- **DEK Size:** 32 bytes (256-bit AES key)
- **Nonce Size:** 12 bytes (96-bit, AES-GCM standard)
- **Tag Size:** 16 bytes (128-bit authentication tag)

**Rationale:**
- **Security:** AES-256 provides quantum-resistant security for the foreseeable future
- **Standards compliance:** NIST recommends 12-byte nonces for AES-GCM
- **No parameterization:** These are cryptographic constants, not configuration options
- **Maintainability:** Single source of truth for all cryptographic operations

**Implementation:**
- Public constants in `AesGcmHelper`: `DekSizeBytes`, `NonceSizeBytes`, `TagSizeBytes`
- Runtime validation enforces exact sizes

**References:**
- Security review Issue #10 (Magic Numbers)
- [AesGcmHelper.cs](Src/Vault.Crypto/Services/AesGcmHelper.cs#L16-L27)

---

### DD-005: RSA Key Size Requirements

**Decision:** Enforce minimum 2048-bit RSA keys, support up to 4096-bit.

**Rationale:**
- **Security:** 2048-bit minimum per NIST/OWASP recommendations
  - 1024-bit RSA is cryptographically weak (deprecated since 2013)
- **Future-proofing:** 4096-bit support for high-security environments
- **Industry standards:** Matches certificate authority requirements

**Enforcement:**
- Certificate creation validates key size during generation
- Certificate loading validates key size before use
- Throws `VaultCryptoException` for insufficient key sizes

**References:**
- Security review Issue #3
- `CertificateManager.CreateVaultCertificate()` - [CertificateManager.cs](Src/Vault.Crypto/Services/CertificateManager.cs)
- `CryptoService.ValidateCertificate()` - [CryptoService.cs](Src/Vault.Crypto/Services/CryptoService.cs)

---

### DD-006: Maximum Payload Size Limits

**Decision:** Enforce 100 KB maximum plaintext/ciphertext size.

**Limits:**
- **Plaintext:** 102,400 bytes (100 KB)
- **Ciphertext:** 102,416 bytes (100 KB + 16-byte tag)
- **Encrypted DEK:** 512 bytes (RSA 4096-bit maximum)

**Rationale:**
- **Use case alignment:** Sized for typical secret payloads (connection strings, API keys, configuration, small certificates)
  - Typical usage: ~4KB (approximately 4,096 characters)
  - 100KB provides 25x headroom for larger configurations
- **DoS protection:** Prevents memory exhaustion attacks
- **Performance:** Optimal for cryptographic operations (RSA + AES-GCM)
- **Resource management:** Bounded memory consumption per operation
- **API layer context:** Library consumed via REST endpoints with authentication/authorization
  - Rate limiting handled at API layer (see DD-020)
  - Size limits prevent per-request resource exhaustion

**Decision History:**
- Initial: 1 MB limit (overly generous for typical use cases)
- Updated (2026-02-13): Reduced to 100 KB based on actual usage patterns

**Implementation:**
- Validation at entry points (`EncryptAsync`, `DecryptAsync`)
- Throws `VaultCryptoException` with correlation ID for monitoring
- Constants: `MaxPlaintextSizeBytes`, `MaxCiphertextSizeBytes`, `MaxEncryptedDekSizeBytes`

**References:**
- Security review Issue #11
- Design decision DD-030 (Rate limiting at API layer)
- [CryptoService.cs](Src/Vault.Crypto/Services/CryptoService.cs#L28-L40)

---

### DD-007: No Versioning in EncryptedPayload (v1.0)

**Decision:** Do NOT add a version field to `EncryptedPayload` for v1.0 release.

**Rationale:**
- **Pre-release status:** No backward compatibility concerns yet
- **Breaking change anyway:** Adding fields to a DTO is always a breaking change regardless of versioning
- **Algorithm lifespan:** RSA-OAEP + AES-256-GCM secure for 10+ years
- **Future strategy:** Create `EncryptedPayloadV2` when algorithm changes are needed (e.g., post-quantum transition)
- **YAGNI principle:** Don't add complexity for hypothetical future needs
- **Serialization reality:** Consumers serialize to JSON, databases, message queues - any field change breaks compatibility

**Alternative approaches when needed:**
- Separate models: `EncryptedPayloadV2`, `EncryptedPayloadV3`
- Envelope/wrapper pattern with version in outer container
- Structure-based version detection
- These avoid the overhead of unused version fields

**References:**
- Security review Issue #10 (Version Field)
- [EncryptedPayload.cs](Src/Vault.Crypto/Models/EncryptedPayload.cs)

---

## Vault.Crypto Library - Memory Security

### DD-008: SelfDestructSecret Pattern (Mission Impossible)

**Decision:** Wrap decrypted secret bytes in `SelfDestructSecret` (formerly `SelfDestructPlaintext`) that self-destructs after first read. Class moved to `Vault.Common.Security` so both `Vault.Crypto` and `Vault.Client` can use it without a circular dependency.

**Rationale:**
- **Single-read enforcement:** Data automatically zeros after first `ConsumeBytes` call
- **Fail-fast design:** Second read throws `InvalidOperationException` (impossible to misuse)
- **Use case alignment:** Matches Azure Key Vault pattern (decrypt → consume → done)
- **Impossible to leak:** No way to keep references or forget to zero memory
- **Developer-friendly:** Single method API, no ceremony, clear error messages

**Implementation:**
- Thread-safe using `SemaphoreSlim` for read serialization
- GC-pinned memory (prevents relocation before zeroing)
- Automatic zeroing in `Dispose()` even if never read
- `IDisposable` for deterministic cleanup

**Key Features:**
- ✅ No backward compatibility concerns (new API)
- ✅ Clean room design (no legacy patterns to support)
- ✅ Prevents accidental plaintext logging
- ✅ Simplifies consumer code (less ceremony)

**References:**
- Security review Issue #2
- [Vault.Common/Security/SelfDestructSecret.cs](Src/Vault.Common/Security/SelfDestructSecret.cs)
- Tests: `Test/Vault.Common.Test/Security/`, `Test/Vault.Crypto.Test/Security/SelfDestructSecretTests.cs`

---

### DD-009: Aggressive Intermediate Buffer Zeroing

**Decision:** Explicitly zero all intermediate cryptographic buffers after use.

**Buffers zeroed:**
- DEK (Data Encryption Keys) - after encryption/decryption
- Ciphertext intermediate buffers
- Authentication tags
- Plaintext spans in `AesGcmHelper`

**Rationale:**
- **Defense in depth:** Even if GC doesn't zero memory promptly
- **Memory disclosure prevention:** Reduces window for memory scraping attacks
- **Explicit is better:** Don't rely on GC behavior for security
- **Span-based operations:** Zero-copy where possible, explicit zeroing where needed

**Implementation:**
- `Array.Clear()` for managed arrays
- `Span<byte>.Clear()` for span operations
- Try-finally blocks ensure zeroing even on exceptions

**References:**
- Security review Issue #2
- `AesGcmHelper.ZeroMemory()` - [AesGcmHelper.cs](Src/Vault.Crypto/Services/AesGcmHelper.cs)
- `CryptoService.DecryptAsync()` - DEK zeroing in finally block

---

### DD-010: GC-Pinned Memory for Secrets

**Decision:** Use pinned memory (`GCHandle`) for secret buffers in `SelfDestructSecret` (via `PinnedBuffer<T>`).

**Rationale:**
- **Memory stability:** Prevents GC from moving secret bytes before zeroing
- **Zeroing guarantee:** Ensures `Array.Clear()` zeros the actual memory location
- **Attack prevention:** Prevents secret copies in multiple memory locations during GC compaction

**Trade-offs:**
- Small performance overhead for pinning/unpinning
- Worth it for high-value secrets

**References:**
- [Vault.Common/Security/PinnedBuffer.cs](Src/Vault.Common/Security/PinnedBuffer.cs)

---

## Vault.Crypto Library - Concurrency & Threading

### DD-011: Lazy<Task<T>> Pattern for Thread-Safe Caching

**Decision:** Use `Lazy<Task<CachedRsaPair>>` for thread-safe, race-free certificate loading.

**Rationale:**
- **Eliminates race conditions:** Lazy<T> guarantees single initialization
- **No semaphores needed:** Built-in thread synchronization
- **Simpler code:** No explicit locking logic required
- **Better performance:** No lock contention under concurrent load
- **No disposal issues:** No semaphore disposal timing bugs

**Previous approach (removed):**
- Double-check locking with SemaphoreSlim
- TOCTOU vulnerability
- Disposal timing issues
- More complex code

**Benefits:**
- ✅ Multiple threads requesting same certificate all await same Task
- ✅ No duplicate certificate loads
- ✅ No ObjectDisposedException possible
- ✅ Cleaner, more maintainable code

**References:**
- Security review Issue #4 and Issue #7
- `CryptoService.GetOrAddAsync()` - [CryptoService.cs](Src/Vault.Crypto/Services/CryptoService.cs)

---

### DD-012: Thread-Safe Fully Random Nonce Generation

**Decision:** Generate AES-GCM nonces using `RandomNumberGenerator.Fill()` for each operation. No counters or sequencing.

**Rationale:**
- **Thread-safe by design:** `RandomNumberGenerator` APIs are safe for concurrent use
- **No shared state:** Eliminates counter contention and rollover concerns
- **Security-aligned:** Fully random 96-bit nonces match DD-003 design

**Implementation:**
- `CachedRsaPair.GenerateNonce()` allocates a 12-byte buffer
- `RandomNumberGenerator.Fill(nonce)` populates nonce bytes
- No `Interlocked` operations or nonce tracking logic

**References:**
- `CachedRsaPair.GenerateNonce()` - [CachedRsaPair.cs](Src/Vault.Crypto/Models/CachedRsaPair.cs)

---

## Vault.Crypto Library - Certificate Management

### DD-013: Thumbprint-Based Certificate Identification

**Decision:** Use certificate thumbprints as primary identifiers, not subject names.

**Rationale:**
- **Unique identification:** Thumbprints are cryptographic hashes (guaranteed unique)
- **Key rotation support:** Multiple certificates can have the same subject during rotation
- **Cache key:** Thumbprints work as dictionary keys
- **Industry standard:** Windows Certificate Store uses thumbprints

**Format:**
- SHA-1 hash of certificate's DER-encoded data (40 hex characters)
- Normalized: Uppercase, no spaces

**References:**
- `CryptoService.EncryptAsync()` - [CryptoService.cs](Src/Vault.Crypto/Services/CryptoService.cs)
- `CertificateManager` - [CertificateManager.cs](Src/Vault.Crypto/Services/CertificateManager.cs)

---

### DD-014: Custom OID for Vault Certificate Identification

**Decision:** Use custom OID (1.3.6.1.4.1.99999.1.1) to mark Vault certificates.

**Rationale:**
- **Disambiguation:** Distinguishes Vault certificates from other certificates in store
- **Additional validation:** Prevents accidental use of non-Vault certificates
- **Standards compliance:** OID format follows X.509 standards

**Implementation:**
- OID embedded in certificate during creation
- Required during certificate validation (VH-005)
- Certificates without the Vault OID are rejected

**Note:** Enterprise deployments should obtain a proper OID from IANA.

**References:**
- `CertificateManager.CreateVaultCertificate()` - [CertificateManager.cs](Src/Vault.Crypto/Services/CertificateManager.cs)

---

### DD-015: Subject Pattern for Certificate Naming

**Decision:** Use "CN=Vault: {VaultName}" subject pattern.

**Rationale:**
- **Searchability:** Easy to identify Vault certificates in certificate store
- **Structured naming:** Pattern enables programmatic extraction of vault name
- **Human-readable:** Clear purpose when viewing certificates in store

**Format:** `CN=Vault: MyVaultName, O=MyOrganization, OU=Security`

**References:**
- `CertificateManager.CreateVaultCertificate()` - [CertificateManager.cs](Src/Vault.Crypto/Services/CertificateManager.cs)

---

### DD-016: LocalMachine Certificate Store Location

**Decision:** Default to LocalMachine certificate store (not CurrentUser).

**Rationale:**
- **Server workloads:** Services run under SYSTEM/Network Service accounts
- **Shared access:** Multiple services can access same certificates
- **Security:** Requires administrator privileges to install (appropriate for crypto keys)

**Considerations:**
- Requires administrator privileges for installation
- Tests document this requirement
- Appropriate for production server scenarios

**References:**
- `CertificateManager` - [CertificateManager.cs](Src/Vault.Crypto/Services/CertificateManager.cs)

---

### DD-017: Certificate Validation Requirements

**Decision:** Comprehensive certificate validation before use.

**Validation checks:**
1. Subject pattern ("CN=Vault:" prefix)
2. RSA key size (minimum 2048-bit)
3. Expiration dates (NotBefore/NotAfter)
4. Key usage flags (DataEncipherment + KeyEncipherment)
5. Has private key (for decryption operations)
6. Custom OID (required — VH-005)

**Rationale:**
- **Security:** Prevents use of inappropriate or weak certificates
- **Compliance:** Meets security best practices
- **Error prevention:** Fails fast with clear error messages

**Implementation:**
- Validation at certificate loading time
- Throws `VaultCryptoException` with clear messages
- Configurable revocation checking (CRL/OCSP)

**References:**
- Security review Issue #1
- `CryptoService.ValidateCertificate()` - [CryptoService.cs](Src/Vault.Crypto/Services/CryptoService.cs)

---

### DD-018: Configurable Revocation Checking

**Decision:** Make certificate revocation checking (CRL/OCSP) configurable.

**Default:** `EnableRevocationCheck = true` (production security)

**Rationale:**
- **Production:** Enable revocation checking to detect compromised certificates
- **Development:** Disable for self-signed certificates without revocation infrastructure
- **Testing:** Disable to avoid network dependencies
- **Flexibility:** Different environments have different needs

**Implementation:**
- Constructor parameter: `enableRevocationCheck`
- Options object: `CryptoServiceOptions.EnableRevocationCheck`

**References:**
- [CryptoService.cs](Src/Vault.Crypto/Services/CryptoService.cs)
- [CryptoServiceOptions.cs](Src/Vault.Crypto/Models/CryptoServiceOptions.cs)

---

### DD-018b: PFX Password Requirements - No Empty Passwords

**Decision:** Reject empty passwords when exporting or importing PFX files containing private keys.

**Password Validation:**
- **Minimum requirement:** Non-empty, non-whitespace string
- **Implementation:** `Guard.Against.NullOrWhiteSpace(password, nameof(password))`
- **Applies to:** Both `ExportCertificateToPfx()` and `ImportCertificateFromPfx()`

**Rationale:**
- **Security:** Empty passwords provide zero protection for private keys at rest
- **False security:** Empty-password PFX files create false sense of security
- **Attack scenario:** If PFX file is stolen, empty password = immediate key compromise
- **Industry practice:** All major PKI tools require non-empty passwords

**Password Recommendations:**
- **Minimum:** At least 1 character (enforced by library)
- **Recommended:** 12+ characters with mixed case, numbers, and symbols
- **Best practice:** Use password manager to generate strong passwords
- **Operational:** Store passwords in secure key management system (e.g., Azure Key Vault, HashiCorp Vault)

**Future Enhancements (Not Currently Implemented):**
1. **Minimum length:** Require 8-12 character minimum
2. **Complexity rules:** Require mixed case, numbers, symbols
3. **Entropy validation:** Calculate password entropy, require minimum bits
4. **Password strength meter:** Return strength score for user feedback
5. **Integration:** Accept `SecureString` to avoid plaintext password in memory

**Breaking Change Justification:**
- Previous behavior allowed empty passwords (security vulnerability)
- New behavior rejects empty passwords (security improvement)
- Migration path: Re-export PFX files with proper passwords
- No backward compatibility mode needed (empty passwords never secure)

**Error Messages:**
- Import: `"Required input password cannot be null or white space. (Parameter 'password')"`
- Export: `"Required input password cannot be null or white space. (Parameter 'password')"`

**References:**
- Security audit Issue #4 (resolved)
- [CertificateManager.ExportCertificateToPfx()](Src/Vault.Crypto/Services/CertificateManager.cs#L167)
- [CertificateManager.ImportCertificateFromPfx()](Src/Vault.Crypto/Services/CertificateManager.cs#L195)

---

### DD-018a: Deployment Security Context - Backend Server Environment

**Decision:** Library assumes deployment on administrator-only backend servers; additional file-level ACLs on exported PFX files are not implemented.

**Deployment Assumptions:**
- **Environment:** Backend application servers (not client machines)
- **Physical access:** Restricted to authorized administrators
- **Network access:** Protected by network security controls (firewalls, VPNs)
- **File system access:** Server-level security controls access to file system
- **Process execution:** Library runs with appropriate service account privileges

**Security Model:**
- **Server-level:** Physical security, network segmentation, authentication/authorization
- **OS-level:** Windows security policies, group policies, audit logging
- **Application-level:** This library (cryptographic operations)

**Rationale for No File ACL Protection:**
- Setting file ACLs to "Administrators only" provides no additional security when only administrators can access the server
- Redundant security controls complicate operations without improving security posture
- Server-level access controls are the primary security boundary
- File permissions inherit from server security configuration

**Security Trade-offs:**
- ✅ **Accepted:** Administrators on the server can access exported PFX files
- ✅ **Mitigated by:** Strong passwords required for PFX encryption (Issue #4)
- ✅ **Mitigated by:** Administrator access should be audited and monitored at infrastructure level
- ❌ **Not applicable:** Protection against local privilege escalation (server hardening responsibility)
- ❌ **Not applicable:** Multi-tenant scenarios where non-admins have server access

**Documentation Requirements:**
- Deployment documentation must specify backend server requirements
- Security documentation must outline access control assumptions
- Operational runbooks must include administrator access audit procedures

**Alternative Approaches (Not Implemented):**
1. DPAPI encryption (ties to machine/user context, complicates key portability)
2. Hardware Security Module (HSM) integration (out of scope for library)
3. File-level ACLs (redundant given deployment context)

**References:**
- Security audit Issue #2 (marked as "WON'T FIX - NOT APPLICABLE")
- [CertificateManager.ExportCertificateToPfx()](Src/Vault.Crypto/Services/CertificateManager.cs#L152-L177)

---

### DD-029: CertificateBindingId for Certificate-to-Vault Cryptographic Binding

**Decision:** Embed a GUID-based `CertificateBindingId` in certificate custom extensions and require validation during all cryptographic operations. Both certificate thumbprint AND `CertificateBindingId` must be provided by callers and validated against the certificate.

**Rationale:**
- **Defense against rogue certificates:** An attacker with administrator access to the VM could install a certificate with correct subject pattern (`CN=Vault:`), custom OID (`1.3.6.1.4.1.99999.1.1`), and valid key usage flags. Without additional binding, this rogue certificate could be used for unauthorized decrypt operations.
- **Cryptographic binding:** The `CertificateBindingId` (128-bit GUID) is embedded in the certificate during creation and signed by the certificate's private key. An attacker cannot forge a certificate with a specific `CertificateBindingId` without access to the original private key.
- **Database authority:** The `Vaults` table stores the binding: `(Thumbprint, CertificateBindingId)`. Even if an attacker extracts a thumbprint from logs or configuration, they cannot guess the correct GUID (2^128 possible values).
- **Multi-vault support:** Each vault has a unique `CertificateBindingId`, enabling one REST API instance to manage multiple vaults with separate cryptographic identities.
- **DR/SRM compatibility:** Unlike TPM or HSM-based solutions, `CertificateBindingId` travels with the certificate and database during VM migration between datacenters. No hardware dependency.
- **Operational simplicity:** CLI workflow remains clean:
  1. Generate `CertificateBindingId` (GUID)
  2. Create certificate (returns thumbprint)
  3. Insert vault record with both values (single operation, no updates)

**Implementation:**
- **Certificate creation:** `VaultCertificateOptions.CertificateBindingId` property (required)
- **Custom extension:** OID `1.3.6.1.4.1.99999.1.2` ("Certificate Binding Identifier") stores GUID bytes
- **Validation:** Both `EncryptAsync()` and `DecryptAsync()` accept `certificateBindingId` parameter
- **Cache key:** Cache entries keyed by `"{thumbprint}:{certificateBindingId}"` to prevent cache confusion
- **Extraction helper:** `CertificateHelper.ExtractCertificateBindingId(certificate)` for validation

**Security properties:**
- ✅ Prevents certificate forgery
- ✅ Requires knowledge of both thumbprint AND GUID to decrypt
- ✅ GUID is cryptographically bound in certificate (cannot be tampered without breaking signature)
- ✅ Database is source of truth for valid bindings
- ✅ Fails fast with clear security exception on mismatch
- ✅ No performance impact (GUID comparison is O(1))
- ✅ Constant-time GUID comparison prevents timing side-channel attacks (Issue #5)

**Timing properties (Issue #5 resolution):**
The `CertificateBindingId` is treated as a security secret and compared using constant-time operations (`CryptographicOperations.FixedTimeEquals()`) to prevent timing side-channel attacks. While the GUID is embedded in the certificate (public after extraction), during attack scenarios the attacker attempts to use a rogue certificate and must guess the correct GUID. Constant-time comparison prevents attackers from using timing measurements to recover the GUID byte-by-byte, maintaining the full 2^128 guessing protection.

**Threat mitigation:**

| Threat | Without CertificateBindingId | With CertificateBindingId |
|--------|------------------------------|---------------------------|
| Attacker installs rogue cert with correct subject/OID | ✅ Attack succeeds | ❌ Attack fails (wrong GUID) |
| Attacker extracts thumbprint from logs | ✅ Can decrypt if cert installed | ❌ Still needs GUID (2^128 guesses) |
| Legitimate certificate rotation | ✅ Update DB thumbprint | ✅ Update DB with new thumbprint + GUID |
| DR failover to secondary datacenter | ✅ Works | ✅ Works (no hardware dependency) |

**Alternatives considered:**
- ❌ **Thumbprint-only validation** → No defense against rogue certificates with matching subject/OID
- ❌ **Configuration-based pinning** → Requires config management, harder to sync with database
- ❌ **TPM/HSM-based binding** → Breaks DR portability requirements (VMs must be portable across VMware clusters)
- ✅ **CertificateBindingId (chosen)** → Cryptographically bound, database-backed, DR-compatible

**Breaking change:** This adds required parameters to `ICryptoService.EncryptAsync()` and `DecryptAsync()` methods. Accepted as part of the VH-006 security fix (v1.0).

**References:**
- Security audit Issue #21 (Certificate Pinning)
- [security_issues.md](security_issues.md#21-no-certificate-pinning-validation)
- DD-013 (Thumbprint-Based Identification)
- DD-014 (Custom OID)
- [Architecture documentation](docs/Context/architecture.md.md) - Vault table schema
- [Data models](docs/specs/data-models.md.md) - VaultKeys table

---

## Vault.Crypto Library - Error Handling

### DD-019: VaultCryptoException with Correlation IDs

**Decision:** Use uniform exception type (`VaultCryptoException`) with correlation IDs.

**Rationale:**
- **Security:** Prevents information disclosure through error messages
- **Diagnostics:** Correlation IDs enable log correlation
- **Consistency:** Single exception type simplifies error handling
- **Timing attack resistance:** Uniform error responses prevent timing side-channels

**Pattern:**
```csharp
var correlationId = Guid.NewGuid().ToString();
_logger.LogError("[{CorrelationId}] Detailed error message", correlationId, details);
throw new VaultCryptoException(correlationId); // Generic message to caller
```

**Benefits:**
- ✅ User sees: "Cryptographic operation failed. Contact support with correlation ID: {guid}"
- ✅ Logs contain: Detailed error with same correlation ID
- ✅ No sensitive information leaked to caller
- ✅ Support can troubleshoot with correlation ID

**References:**
- Security review Issue #8
- [VaultCryptoException.cs](Src/Vault.Crypto/Exceptions/VaultCryptoException.cs)

---

### DD-020: Internal Library Logging with Sanitized Caller-Facing Errors

**Decision:** Library logs internal diagnostic/security events through `ILogger`, while exposing only generic `VaultCryptoException` messages with correlation IDs to callers.

**Rationale:**
- **Operational diagnostics:** Internal logs are required to investigate cryptographic and certificate issues in production.
- **Security boundary:** Callers should not receive implementation details (certificate metadata, crypto failure specifics, stack traces).
- **Separation of concerns:** Library records security/diagnostic events; consuming applications decide log sinks, retention, and alerting policies.
- **Correlation support:** Correlation IDs bridge caller-visible failures and internal detailed logs.

**What library does:**
- Logs internal details via `ILogger` with correlation IDs.
- Throws `VaultCryptoException` with generic message + correlation ID only.
- Avoids exposing sensitive internals in public exception messages.

**What consumers do:**
- Catch `VaultCryptoException` at application boundaries.
- Return/store only generic error text and correlation ID for support workflows.
- Use their own logging pipeline, retention controls, and security monitoring.

**References:**
- Security review Issue #13
- [CryptoService.cs](Src/Vault.Crypto/Services/CryptoService.cs)
- [VaultCryptoException.cs](Src/Vault.Crypto/Exceptions/VaultCryptoException.cs)

---

### DD-021: Specific Exception Handling (Not Catch-All)

**Decision:** Catch specific exception types, not bare `catch` blocks.

**Rationale:**
- **Critical exceptions must propagate:** OutOfMemoryException, AccessViolationException, StackOverflowException
- **Debugging:** Catch-all hides serious problems
- **IDisposable pattern:** Dispose() methods MUST swallow exceptions (per .NET guidelines)

**Patterns used:**
- `catch (CryptographicException)` - Handle expected cryptographic failures
- `catch` with re-throw - Ensure cleanup, then re-throw
- `catch` in Dispose() - Correct per IDisposable pattern

**References:**
- Security review Issue #13
- [CertificateManager.cs](Src/Vault.Crypto/Services/CertificateManager.cs#L298)

---

## Vault.Crypto Library - Configuration & Operations

### DD-022: Configurable Cache Expiration

**Decision:** Make RSA key pair cache expiration configurable (default: 60 minutes).

**Rationale:**
- **Different requirements:** High-security vs. performance-critical scenarios
- **Certificate rotation:** Shorter expiration enables faster rotation response
- **Performance:** Longer expiration reduces CPU overhead
- **Flexibility:** Each deployment can optimize for their needs

**Configuration options:**
- Constructor parameter: `cacheExpiration` (TimeSpan)
- Options object: `CryptoServiceOptions.CacheExpiration`
- Validation: Minimum 1 minute, maximum 24 hours

**Guidance:**
- **High-security:** 15-30 minutes (faster rotation response, higher CPU cost)
- **Performance-critical:** 2-4 hours (lower overhead, slower rotation)
- **Balanced (default):** 60 minutes (good security, reasonable performance)

**References:**
- Security review Issue #14
- [CryptoService.cs](Src/Vault.Crypto/Services/CryptoService.cs)
- [CryptoServiceOptions.cs](Src/Vault.Crypto/Models/CryptoServiceOptions.cs)

---

### DD-023: Manual Cache Invalidation Support

**Decision:** Provide `InvalidateKeyCache()` method for manual cache eviction.

**Rationale:**
- **Certificate rotation:** Force immediate use of new certificate
- **Key compromise:** Emergency cache clearing
- **Operational control:** Administrators can control cache behavior

**Implementation:**
- Removes specified thumbprint from cache
- Disposes cached RSA key pairs safely
- Thread-safe operation

**References:**
- `ICryptoService.InvalidateKeyCache()` - [ICryptoService.cs](Src/Vault.Crypto/Interfaces/ICryptoService.cs)
- `CryptoService.InvalidateKeyCache()` - [CryptoService.cs](Src/Vault.Crypto/Services/CryptoService.cs)

---

### DD-024: Thumbprint Comparison is NOT Constant-Time (By Design)

**Decision:** Certificate thumbprint comparison uses standard string equality (NOT constant-time).

**Rationale:**
- **Thumbprints are PUBLIC identifiers:** Like certificate serial numbers, not secrets
- **Already exposed:** Visible in Windows Certificate Store, logs, APIs, public directories
- **No security value:** An attacker who can measure timing already has access to thumbprints
- **Not a secret:** Thumbprints are SHA-1 hashes of public certificate data

**What IS protected with constant-time operations:**
- RSA private keys - Never compared
- DEKs - Used in constant-time AES-GCM operations, memory zeroed
- Plaintext - Protected by SelfDestructSecret

**Industry standard:** PKI/X.509 standards treat thumbprints as public identifiers

**References:**
- Security review Issue #12
- [CryptoService.cs](Src/Vault.Crypto/Services/CryptoService.cs)

---

## Vault.Crypto Library - API Design

### DD-025: Using Declarations for Resource Management

**Decision:** Use C# 8+ `using` declarations instead of try-finally blocks for IDisposable resources.

**Rationale:**
- **Cleaner code:** Reduces nesting and boilerplate
- **Automatic disposal:** Compiler guarantees disposal at scope end
- **Modern C#:** Idiomatic for C# 8+
- **Maintainability:** Harder to forget disposal

**Pattern:**
```csharp
// Before (try-finally)
var certificate = FindCertificate(thumbprint);
try
{
    // Use certificate
}
finally
{
    certificate.Dispose();
}

// After (using declaration)
using var certificate = FindCertificate(thumbprint);
// Use certificate
// Automatic disposal at scope end
```

**References:**
- Security review Issue #19
- [CryptoService.cs](Src/Vault.Crypto/Services/CryptoService.cs)
- [CertificateManager.cs](Src/Vault.Crypto/Services/CertificateManager.cs)

---

### DD-026: Record with Custom Equality for EncryptedPayload

**Decision:** Use C# record with custom `Equals()` and `GetHashCode()` for structural byte array comparison.

**Rationale:**
- **Record benefits:** Immutability, positional syntax, with-expressions
- **Byte array issue:** Default record equality uses reference equality for arrays
- **Structural comparison:** Two payloads with same byte content should be equal
- **Dictionary support:** Enables use in dictionaries, sets, LINQ operations

**Implementation:**
- Override `Equals(EncryptedPayload?)` - uses `SequenceEqual()` for byte arrays
- Override `GetHashCode()` - structural hashing with `HashCode` API
- Reference equality check first (performance optimization)

**References:**
- Security review Issue #16
- [EncryptedPayload.cs](Src/Vault.Crypto/Models/EncryptedPayload.cs)
- 12 comprehensive equality tests in `EncryptedPayloadTests.cs`

---

### DD-027: ILogger as Optional Dependency

**Decision:** Accept `ILogger<CryptoService>` as optional constructor parameter (default: NullLogger).

**Rationale:**
- **Flexibility:** Works with or without dependency injection
- **No forced dependencies:** Library doesn't require specific logging framework
- **Internal diagnostics:** Enables detailed logging when needed
- **Production-ready:** Null logger for scenarios without logging infrastructure

**Pattern:**
```csharp
public CryptoService(ILogger<CryptoService>? logger = null)
{
    _logger = logger ?? NullLogger<CryptoService>.Instance;
}
```

**References:**
- [CryptoService.cs](Src/Vault.Crypto/Services/CryptoService.cs)

---

### DD-028: Options Pattern Support

**Decision:** Support both constructor parameters and options object pattern for configuration.

**Rationale:**
- **Simple scenarios:** Direct constructor parameters for basic usage
- **DI scenarios:** Options pattern integrates with Microsoft.Extensions.Options
- **Configuration:** Enables appsettings.json configuration
- **Flexibility:** Multiple ways to configure based on use case

**Patterns supported:**
```csharp
// Direct parameters (simple)
var service = new CryptoService(logger, enableRevocationCheck: true, 
                               cacheExpiration: TimeSpan.FromMinutes(30));

// Options object (DI/configuration)
var options = new CryptoServiceOptions 
{ 
    CacheExpiration = TimeSpan.FromMinutes(30),
    EnableRevocationCheck = true 
};
var service = new CryptoService(options, logger);
```

**References:**
- [CryptoService.cs](Src/Vault.Crypto/Services/CryptoService.cs)
- [CryptoServiceOptions.cs](Src/Vault.Crypto/Models/CryptoServiceOptions.cs)
- [appsettings.crypto.json](docs/examples/appsettings.crypto.json)

---

### DD-030: Rate Limiting at API Layer, Not Library Layer

**Decision:** Do NOT implement rate limiting or throttling within the Vault.Crypto library. Rate limiting is the responsibility of the consuming REST API layer.

**Rationale:**
- **Architectural layering:** Cryptographic library should focus on correctness, security, and performance
  - Library layer: Core cryptographic operations
  - API layer: Authentication, authorization, rate limiting, request validation
- **API layer has better context:**
  - User/service principal identity (Windows Integration / Microsoft Entra)
  - Per-user or per-service quotas (different limits for different roles)
  - Distributed rate limiting across multiple API instances
  - Request patterns and business logic requirements
- **Deployment model:** Library consumed via REST API endpoints protected by:
  - Windows Integrated Authentication
  - Microsoft Entra ID (Azure Active Directory) user/group authorization
  - Similar to Azure Key Vault's security model
- **Existing DoS protection in library:**
  - 100KB maximum payload size prevents memory exhaustion attacks
  - Input validation on all cryptographic parameters
  - Fully random 96-bit nonces (no shared counter state)
- **Reusability:** Rate limiting requirements vary by deployment scenario
  - Single-tenant vs. multi-tenant
  - Internal services vs. external APIs
  - Development vs. production environments

**API Layer Implementation:**
Recommended rate limiting using ASP.NET Core middleware:
```csharp
builder.Services.AddRateLimiter(options =>
{
    options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(context =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: context.User.Identity?.Name ?? context.Request.Headers.Host.ToString(),
            factory: partition => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 100,        // 100 requests per window
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0
            }));
});
```

**Alternatives considered:**
- ❌ Library-level SemaphoreSlim throttling → Creates tight coupling, reduces reusability
- ❌ Per-operation rate limits → Cannot account for user identity or business logic
- ✅ API middleware (chosen) → Proper separation of concerns, flexible policies

**References:**
- Security review Issue #7
- [security_issues.md](security_issues.md#7-no-rate-limiting-on-cryptographic-operations)
- ASP.NET Core Rate Limiting: https://learn.microsoft.com/en-us/aspnet/core/performance/rate-limit

---

### DD-031: No Memory Integrity Protection for Cached RSA Pairs

**Decision:** Do NOT implement HMAC or other memory integrity protection mechanisms for cached RSA key pairs. Memory integrity protection is not feasible within the library's deployment constraints.

**Rationale:**
- **Threat model limitation:** An attacker with memory access to modify cached RSA keys also has access to:
  - Any HMAC secret key stored in process memory
  - The entire .NET process address space
  - Ability to modify verification logic itself
- **HMAC key storage problem:**
  - **In-memory key:** Attacker can modify both RSA keys AND HMAC key → No protection
  - **Hardcoded in binary:** Reversible via decompilation/reverse engineering
  - **Configuration file:** Still accessible to attacker with sufficient privileges
  - **Hardware-backed key (TPM/HSM):** Breaks disaster recovery portability requirements
- **Disaster recovery constraints:**
  - VMs must be portable across datacenters and VMware clusters
  - Hardware-specific bindings (TPM, HSM) would fail during DR failover
  - Cannot rely on hardware-backed integrity verification
- **Existing protections more effective:**
  - **Windows process isolation:** Prevents cross-process memory access
  - **DEP/ASLR:** Makes memory corruption attacks difficult
  - **.NET code signing:** Assembly integrity verified by CLR
  - **Windows Integrated Auth:** Restricts API access to authorized users
  - **Certificate Store ACLs:** Private keys protected by OS-level permissions
- **Attack prerequisites make memory tampering impractical:**
  - Attacker needs: Memory corruption vulnerability OR debugger attachment OR kernel-level access
  - If attacker has these capabilities, they can:
    - Bypass any software-only integrity checks
    - Directly read plaintext from memory before encryption
    - Hook cryptographic APIs to capture keys
  - Memory integrity checks don't elevate security against this threat level

**Comparison with other security issues:**
- **Issue #2 (ACL protection):** Handled by Windows Certificate Store permissions (deployment context)
- **Issue #7 (Rate limiting):** Handled by API layer with user authentication context
- **Issue #10 (Memory integrity):** Handled by OS-level protections (process isolation, DEP, code signing)

**Defense-in-depth layers (most to least effective for this threat):**
1. ✅ **OS process isolation** - Prevents unauthorized memory access
2. ✅ **Code signing** - Verifies binary integrity before execution
3. ✅ **Windows Certificate Store ACLs** - Protects private key material at rest
4. ✅ **Windows Integrated Auth** - Prevents unauthorized API access
5. ✅ **DEP/ASLR** - Hardens against memory corruption exploits
6. ❌ **Software HMAC** - Ineffective when attacker already has memory access
7. ❌ **Hardware HMAC (TPM/HSM)** - Breaks DR portability requirements

**Alternatives considered:**
- ❌ **Software HMAC with in-memory key** → Key accessible to same attacker who can modify RSA keys
- ❌ **Hardware-backed HMAC (TPM/HSM)** → Breaks disaster recovery VM portability across clusters
- ❌ **Periodic integrity verification** → Adds performance overhead without meaningful security benefit
- ✅ **OS-level protections (chosen)** → Proven defense-in-depth without deployment constraints

**Performance impact:** None (feature not implemented)

**Security impact:** Acceptable - memory tampering requires advanced attack capabilities that already bypass software-only integrity checks

**References:**
- Security review Issue #10
- [security_issues.md](security_issues.md#10-no-integrity-protection-on-cached-rsa-pairs)
- DD-018a (Deployment security context)
- DD-030 (Rate limiting - architectural layering principle)

---

## 📊 Summary Statistics

- **Total Design Decisions:** 33
- **Projects Covered:** 1 (Vault.Crypto Library)
- **Categories:**
  - Core Cryptography: 7 decisions
  - Memory Security: 3 decisions
  - Concurrency & Threading: 2 decisions
  - Certificate Management: 9 decisions
  - Error Handling: 3 decisions
  - Configuration & Operations: 3 decisions
  - API Design: 6 decisions

---

## 🔄 Change Log

| Date | Changes |
|------|---------|
| 2026-02-13 | Initial version - Captured all design decisions from security review and implementation |
| 2026-02-14 | Added DD-029: CertificateBindingId for defense-in-depth certificate validation |
| 2026-02-14 | Updated DD-003: Corrected to reflect fully random nonce generation (implementation change from counter-based approach) |
| 2026-02-14 | Updated DD-003: removed operation counter entirely for simplicity |
| 2026-02-14 | Updated DD-029: Added timing properties section (Issue #5) - constant-time GUID comparison |
| 2026-02-22 | Cleaned up decision ID collisions: renamed duplicate DD-020/DD-021 entries to DD-030/DD-031 and updated references/summary counts |
---

## 📝 Notes

- This document captures design decisions as of v1.0
- Decisions may evolve as the project matures
- Breaking changes should result in new design decision entries
- Document new decisions as they are made during development

---

**Document Owner:** Development Team  
**Review Cadence:** Updated with each major architectural decision
