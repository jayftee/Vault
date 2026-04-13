// <copyright file="CryptoService.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Vault.Common.Correlation;
using Vault.Common.Security;
using Vault.Crypto.Dtos;
using Vault.Crypto.Enums;
using Vault.Crypto.Exceptions;
using Vault.Crypto.Interfaces;
using Vault.Crypto.Models;
using Vault.GuardClauses;

using CryptoSecurity = Vault.Crypto.Security;

namespace Vault.Crypto.Services;

/// <summary>
/// Encrypt and decrypt content using cached RSA public/private keys extracted from certificates
/// identified by a certificate thumbprint to avoid repeated certificate store lookups and
/// expensive handle creation, <see cref="ICryptoService"/>.
/// </summary>
public sealed class CryptoService : ICryptoService
{
    /// <summary>
    /// Maximum allowed plaintext size in bytes (100 KB).
    /// Sized for typical secret payloads (connection strings, API keys, configuration).
    /// </summary>
    private const int MaxPlaintextSizeBytes = 102_400; // 100 KB

    /// <summary>
    /// Maximum allowed ciphertext size in bytes (100 KB + AES-GCM tag).
    /// </summary>
    private const int MaxCiphertextSizeBytes = MaxPlaintextSizeBytes + AesGcmHelper.TagSizeBytes;

    /// <summary>
    /// Maximum allowed encrypted DEK size in bytes (RSA 4096-bit key = 512 bytes).
    /// </summary>
    private const int MaxEncryptedDekSizeBytes = 512;

    /// <summary>
    /// Timeout in seconds for certificate revocation (CRL/OCSP) URL retrieval (RC-014).
    /// </summary>
    private const int RevocationTimeoutSeconds = 30;

    /// <summary>
    /// Maximum number of retries when <see cref="CachedRsaPairRef.Acquire"/> throws
    /// <see cref="ObjectDisposedException"/> due to the cache expiration loop disposing
    /// the entry in the window between <see cref="CertificateKeyCache.GetOrAdd"/> returning
    /// and the caller calling Acquire (VH-012).
    /// </summary>
    private const int MaxAcquireRetries = 3;

    /// <summary>
    /// Whether to check certificate revocation status (CRL/OCSP). Default: true for production security.
    /// Can be disabled for testing scenarios or when certificates are self-signed without revocation infrastructure.
    /// </summary>
    private readonly bool _enableRevocationCheck;

    /// <summary>
    /// The OID that identifies Vault certificates in the Enhanced Key Usage extension.
    /// Supplied by the caller to match the OID used by <see cref="CertificateManager"/>.
    /// VCS-089: Used by <see cref="ValidateCertificate"/> to reject certificates that
    /// lack the Vault OID, preventing rogue certificates with a crafted subject from
    /// being accepted for encryption/decryption.
    /// </summary>
    private readonly string _vaultCertificateOid;

    private readonly CertificateKeyCache _keyCache;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<CryptoService> _logger;
    private readonly IRequestCorrelation? _requestCorrelation;
    private int _disposed; // 0 = active, 1 = disposed — use Interlocked.CompareExchange, not volatile bool (BH2-004)

    /// <summary>
    /// Initializes a new instance of the <see cref="CryptoService"/> class.
    /// </summary>
    /// <param name="vaultCertificateOid">The OID that identifies Vault certificates in the Enhanced Key Usage extension.
    /// Must match the OID used by <see cref="CertificateManager"/> (e.g. "1.3.6.1.4.1.99999.1.1").</param>
    /// <param name="enableRevocationCheck">Whether to check certificate revocation status. Default: true.</param>
    /// <param name="cacheExpiration">Duration for which RSA key pairs are cached. Default: 60 minutes.
    /// Consider shorter durations (15-30 min) for high-security scenarios or longer (2-4 hours) for performance-critical scenarios.</param>
    /// <param name="loggerFactory">Optional logger factory for internal diagnostics. If null, uses NullLoggerFactory.</param>
    /// <param name="requestCorrelation">Optional request correlation context. When supplied, exceptions carry the ambient
    /// <see cref="IRequestCorrelation.RequestId"/> instead of a freshly minted GUID, making exception IDs
    /// traceable directly to the enclosing request in structured logs.</param>
    public CryptoService(
        string vaultCertificateOid,
        bool enableRevocationCheck = true,
        TimeSpan? cacheExpiration = null,
        ILoggerFactory? loggerFactory = null,
        IRequestCorrelation? requestCorrelation = null)
    {
        // VH-008: InvalidOid checks null/whitespace then enforces ASN.1 dotted-numeric format,
        // preventing a misconfigured OID from silently accepting non-Vault certificates.
        Guard.Against.InvalidOid(vaultCertificateOid, nameof(vaultCertificateOid));
        _vaultCertificateOid = vaultCertificateOid;
        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<CryptoService>();
        _enableRevocationCheck = enableRevocationCheck;
        _requestCorrelation = requestCorrelation;
        _keyCache = new CertificateKeyCache(cacheExpiration ?? TimeSpan.FromMinutes(CryptoServiceOptions.DefaultCacheExpirationMinutes), _loggerFactory);
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="CryptoService"/> class with options.
    /// </summary>
    /// <param name="options">Configuration options for the crypto service.</param>
    /// <param name="loggerFactory">Optional logger factory for internal diagnostics. If null, uses NullLoggerFactory.</param>
    /// <param name="requestCorrelation">Optional request correlation context. See primary constructor.</param>
    public CryptoService(CryptoServiceOptions options, ILoggerFactory? loggerFactory = null, IRequestCorrelation? requestCorrelation = null)
        : this(
            Guard.Against.InvalidModel(Guard.Against.Null(options, nameof(options)), nameof(options)).VaultCertificateOid,
            options.EnableRevocationCheck,
            options.CacheExpiration,
            loggerFactory,
            requestCorrelation)
    {
    }

    /// <inheritdoc/>
    public Task<SelfDestructSecret> DecryptAsync(EncryptedPayload payload, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        Guard.Against.Null(payload, nameof(payload));

        return DecryptAsync(payload.Thumbprint, payload.CertificateBindingId, payload.EncryptedDek.ToArray(), payload.Nonce.ToArray(), payload.Ciphertext.ToArray(), cancellationToken);
    }

    /// <inheritdoc/>
    public async Task<SelfDestructSecret> DecryptAsync(string thumbprint, Guid certificateBindingId, byte[] encryptedDek, byte[] nonce, byte[] ciphertext, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        Guard.Against.NullOrWhiteSpace(thumbprint, nameof(thumbprint));
        Guard.Against.Default(certificateBindingId, nameof(certificateBindingId));
        Guard.Against.NullOrEmpty(encryptedDek, nameof(encryptedDek));
        Guard.Against.NullOrEmpty(nonce, nameof(nonce));
        Guard.Against.NullOrEmpty(ciphertext, nameof(ciphertext));

        cancellationToken.ThrowIfCancellationRequested();

        // Defense-in-depth: Validate nonce size before expensive operations (Issue #3)
        if (nonce.Length != AesGcmHelper.NonceSizeBytes)
        {
            var correlationId = NewCorrelationId();

            // VH-011: Log a generic message only — no sizes, no expected values.
            // An attacker with log access must not learn internal validation parameters.
            _logger.LogWarning("[{CorrelationId}] Input validation failed", correlationId);

            throw new VaultCryptoException(correlationId);
        }

        // VCS-005: Validate minimum ciphertext length — must contain at least the AES-GCM authentication tag.
        // Without this check a too-short ciphertext bypasses CryptoService validation and reaches
        // AesGcmHelper.Decrypt, which throws a raw CryptographicException that callers could inspect.
        if (ciphertext.Length < AesGcmHelper.TagSizeBytes)
        {
            var correlationId = NewCorrelationId();

            // VH-011: Generic message only.
            _logger.LogWarning("[{CorrelationId}] Input validation failed", correlationId);

            throw new VaultCryptoException(correlationId);
        }

        // Defense-in-depth: Size validation to prevent DoS attacks
        if (ciphertext.Length > MaxCiphertextSizeBytes)
        {
            var correlationId = NewCorrelationId();

            // VH-011: Generic message only.
            _logger.LogWarning("[{CorrelationId}] Input validation failed", correlationId);

            throw new VaultCryptoException(correlationId);
        }

        if (encryptedDek.Length > MaxEncryptedDekSizeBytes)
        {
            var correlationId = NewCorrelationId();

            // VH-011: Generic message only.
            _logger.LogWarning("[{CorrelationId}] Input validation failed", correlationId);

            throw new VaultCryptoException(correlationId);
        }

        var formattedThumbprint = CertificateHelper.NormalizeThumbprint(thumbprint);

        cancellationToken.ThrowIfCancellationRequested();

        // VH-012: Retry if the expiration loop disposes the ref in the narrow window
        // between GetOrAdd returning and Acquire being called.
        using var operationRef = AcquireRsaPairWithRetry(formattedThumbprint, certificateBindingId, cancellationToken);
        var rsaPair = operationRef.Pair;

        if (rsaPair.Private == null)
        {
            var correlationId = NewCorrelationId();

            _logger.LogError(
                "[{CorrelationId}] Decryption failed: certificate does not have an associated RSA private key",
                correlationId);

            throw new VaultCryptoException(correlationId);
        }

        var rsaPrivateKey = rsaPair.Private;
        PinnedBuffer<byte>? pinnedDek = null;
        PinnedBuffer<byte>? pinnedPlaintext = null;

        try
        {
            // VH-004e: Unwrap DEK directly into a born-pinned buffer via RSA TryDecrypt.
            // No unpinned byte[] ever holds the raw DEK.
            pinnedDek = new PinnedBuffer<byte>(AesGcmHelper.DekSizeBytes);
            if (!rsaPrivateKey.TryDecrypt(encryptedDek, pinnedDek.Span, RSAEncryptionPadding.OaepSHA256, out _))
            {
                var correlationId = NewCorrelationId();
                _logger.LogError("[{CorrelationId}] DEK unwrap failed: decrypted output exceeds expected DEK size", correlationId);
                throw new VaultCryptoException(correlationId);
            }

            // VH-004c: Decrypt directly into a born-pinned buffer.
            // The buffer is allocated on the pinned object heap — it was never at risk of
            // GC relocation, and no unpinned intermediate byte[] ever holds plaintext.
            int plaintextCapacity = ciphertext.Length - AesGcmHelper.TagSizeBytes;
            pinnedPlaintext = new PinnedBuffer<byte>(plaintextCapacity);

            // VH-006: Bind ciphertext to its certificate thumbprint and binding ID via AAD.
            // Decryption fails if the metadata does not match what was present at encrypt time.
            var aad = Encoding.UTF8.GetBytes($"{formattedThumbprint}:{certificateBindingId}");
            int bytesWritten = AesGcmHelper.Decrypt(ciphertext, nonce, pinnedDek.Span, pinnedPlaintext.FullSpan, aad);
            pinnedPlaintext.Length = bytesWritten;

            // Transfer ownership of the pinned buffer to SelfDestructSecret.
            // From this point the wrapper is responsible for zeroing it on first read or dispose.
            var result = new SelfDestructSecret(pinnedPlaintext);

            // Ownership successfully transferred — do not dispose the buffer in finally.
            pinnedPlaintext = null;

            return result;
        }
        catch (Exception ex) when (ex is not OperationCanceledException && !CryptoSecurity.ExceptionFilters.IsFatal(ex))
        {
            var correlationId = NewCorrelationId();
            _logger.LogError(ex, "[{CorrelationId}] Decrypt operation failed", correlationId);
            throw new VaultCryptoException(correlationId);
        }
        finally
        {
            // VH-004e: PinnedBuffer zeroes the DEK on dispose — no manual ZeroDek needed.
            pinnedDek?.Dispose();

            // VH-004c: Dispose the pinned buffer if SelfDestructSecret never took ownership.
            pinnedPlaintext?.Dispose();
        }
    }

    /// <inheritdoc/>
    public async Task<EncryptedPayload> EncryptAsync(byte[] plaintext, string thumbprint, Guid certificateBindingId, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        Guard.Against.NullOrEmpty(plaintext, nameof(plaintext));
        Guard.Against.NullOrWhiteSpace(thumbprint, nameof(thumbprint));
        Guard.Against.Default(certificateBindingId, nameof(certificateBindingId));

        cancellationToken.ThrowIfCancellationRequested();

        // Defense-in-depth: Size validation to prevent DoS attacks
        if (plaintext.Length > MaxPlaintextSizeBytes)
        {
            var correlationId = NewCorrelationId();

            // VH-011: Generic message only.
            _logger.LogWarning("[{CorrelationId}] Input validation failed", correlationId);

            throw new VaultCryptoException(correlationId);
        }

        var formattedThumbprint = CertificateHelper.NormalizeThumbprint(thumbprint);

        cancellationToken.ThrowIfCancellationRequested();

        // VH-012: Retry if the expiration loop disposes the ref in the narrow window
        // between GetOrAdd returning and Acquire being called.
        using var operationRef = AcquireRsaPairWithRetry(formattedThumbprint, certificateBindingId, cancellationToken);
        var rsaPair = operationRef.Pair;

        if (rsaPair.Public == null)
        {
            var correlationId = NewCorrelationId();

            _logger.LogError(
                "[{CorrelationId}] Encryption failed: certificate does not have an associated RSA public key",
                correlationId);

            throw new VaultCryptoException(correlationId);
        }

        var rsaPublicKey = rsaPair.Public;

        PinnedBuffer<byte>? pinnedDek = null;

        try
        {
            // VH-004e: Generate DEK directly into a born-pinned buffer.
            // No unpinned byte[] ever holds the raw DEK.
            pinnedDek = new PinnedBuffer<byte>(AesGcmHelper.DekSizeBytes);
            AesGcmHelper.GenerateDek(pinnedDek.Span);

            var nonce = AesGcmHelper.GenerateNonce();

            // VH-006: Bind ciphertext to its certificate thumbprint and binding ID via AAD.
            // Decryption will fail if these values do not match at decrypt time.
            var aad = Encoding.UTF8.GetBytes($"{formattedThumbprint}:{certificateBindingId}");
            var (ciphertext, _) = AesGcmHelper.EncryptWithNonce(plaintext, pinnedDek.Span, nonce, aad);

            // RSA-encrypt the DEK via TryEncrypt to avoid creating an unpinned byte[] copy.
            // The encrypted DEK is ciphertext — not sensitive.
            var encryptedDek = new byte[rsaPublicKey.KeySize / 8];
            if (!rsaPublicKey.TryEncrypt(pinnedDek.Span, encryptedDek, RSAEncryptionPadding.OaepSHA256, out _))
            {
                throw new CryptographicException("RSA encryption of DEK failed — destination buffer too small.");
            }

            return new EncryptedPayload(formattedThumbprint, certificateBindingId, encryptedDek, nonce, ciphertext);
        }
        catch (Exception ex) when (ex is not OperationCanceledException && !CryptoSecurity.ExceptionFilters.IsFatal(ex))
        {
            var correlationId = NewCorrelationId();
            _logger.LogError(ex, "[{CorrelationId}] Encrypt operation failed", correlationId);
            throw new VaultCryptoException(correlationId);
        }
        finally
        {
            // VH-004e: PinnedBuffer zeroes the DEK on dispose — no manual ZeroDek needed.
            pinnedDek?.Dispose();

            // VCS-001: Zero the caller-supplied plaintext buffer.
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <inheritdoc/>
    public void InvalidateKeyCache(string thumbprint)
    {
        ThrowIfDisposed();
        Guard.Against.NullOrWhiteSpace(thumbprint, nameof(thumbprint));

        var thumbprintFormatted = CertificateHelper.NormalizeThumbprint(thumbprint);
        _keyCache.Invalidate(thumbprintFormatted);
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        // BH2-004: atomic CAS prevents a double-dispose race where two threads both read
        // _disposed == false, both proceed, and both call _keyCache.Dispose() — potentially
        // double-disposing native CNG handles. Matches the pattern in PinnedBuffer / SelfDestructSecret.
        if (Interlocked.CompareExchange(ref _disposed, 1, 0) != 0)
        {
            return;
        }

        _keyCache.Dispose();
        GC.SuppressFinalize(this);
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.CompareExchange(ref _disposed, 1, 0) != 0)
        {
            return;
        }

        await _keyCache.DisposeAsync().ConfigureAwait(false);
        GC.SuppressFinalize(this);
    }

    /// <summary>
    /// Compares two GUIDs in constant time to prevent timing side-channel attacks.
    /// Issue #5: CertificateBindingId is a security secret used to prevent rogue certificate attacks.
    /// Standard GUID comparison could leak information about the expected GUID through timing variations.
    /// </summary>
    /// <param name="a">First GUID to compare.</param>
    /// <param name="b">Second GUID to compare.</param>
    /// <returns>True if the GUIDs are equal, false otherwise.</returns>
    /// <remarks>
    /// Uses CryptographicOperations.FixedTimeEquals() to ensure constant-time comparison,
    /// preventing attackers from using timing measurements to recover the GUID byte-by-byte.
    /// </remarks>
    private static bool ConstantTimeGuidEquals(Guid a, Guid b)
    {
        Span<byte> aBytes = stackalloc byte[CertificateHelper.GuidByteLength];
        Span<byte> bBytes = stackalloc byte[CertificateHelper.GuidByteLength];

        a.TryWriteBytes(aBytes);
        b.TryWriteBytes(bBytes);

        return CryptographicOperations.FixedTimeEquals(aBytes, bBytes);
    }

    private X509Certificate2? FindCertificate(string thumbprint)
    {
        var certificate = CertificateValidator.FindByThumbprint(thumbprint);
        if (certificate == null)
        {
            return null;
        }

        try
        {
            // If validation fails, certificate will be disposed in catch block
            ValidateCertificate(certificate);

            return certificate;
        }
        catch
        {
            // Clean up certificate on validation failure to prevent memory leak
            certificate?.Dispose();
            throw;
        }
    }

    private void ValidateCertificate(X509Certificate2 certificate)
    {
        var result = CertificateValidator.Validate(certificate, _vaultCertificateOid);

        if (!result.IsValid)
        {
            var correlationId = NewCorrelationId();

            var logMessage = result.FailureReason switch
            {
                CertificateValidationFailure.NotWithinValidityPeriod =>
                    "Certificate validation failed: certificate is expired or not yet valid",
                CertificateValidationFailure.SubjectPatternMismatch =>
                    "Certificate validation failed: certificate subject does not match expected format",
                CertificateValidationFailure.MissingRsaPublicKey =>
                    "Certificate validation failed: certificate does not contain an RSA public key",
                CertificateValidationFailure.KeySizeBelowMinimum =>
                    "Certificate validation failed: RSA key size is below minimum required size",
                CertificateValidationFailure.KeyUsageNotPermitted =>
                    "Certificate validation failed: key usage does not permit encryption operations",
                CertificateValidationFailure.MissingVaultOid =>
                    "Certificate validation failed: certificate does not contain the required Vault OID",
                CertificateValidationFailure.MissingPrivateKey =>
                    "Certificate validation failed: certificate does not have an associated private key",
                _ =>
                    "Certificate validation failed",
            };

            _logger.LogError("[{CorrelationId}] {Message}", correlationId, logMessage);

            throw new VaultCryptoException(correlationId);
        }

        // Certificate chain / revocation check is unique to CryptoService
        ValidateCertificateChain(certificate);
    }

    private void ValidateCertificateChain(X509Certificate2 certificate)
    {
        // BH2-005: delegates to the shared CertificateValidator.GetCriticalChainErrors so
        // that the same logic covers both the decrypt path (here) and the PFX export path
        // (CertificateManager.FindValidatedCertificate). UntrustedRoot is excluded from
        // critical errors because Vault certificates are self-signed by design (VH-022, AR-012).
        var criticalErrors = CertificateValidator.GetCriticalChainErrors(
            certificate,
            _enableRevocationCheck,
            RevocationTimeoutSeconds);

        if (criticalErrors.Count == 0)
        {
            _logger.LogDebug("Certificate chain validation successful");
            return;
        }

        var correlationId = NewCorrelationId();

        // IL-009: Do not log error count — it leaks how many chain issues a crafted cert triggers.
        _logger.LogError(
            "[{CorrelationId}] Certificate chain validation failed",
            correlationId);

        // VCS-052: Do not populate exception.Data with certificate metadata.
        throw new VaultCryptoException(correlationId);
    }

    /// <summary>
    /// VH-012: Acquires a live <see cref="CachedRsaPairRef"/> for the given thumbprint, retrying
    /// up to <see cref="MaxAcquireRetries"/> times if the cache expiration loop races and disposes
    /// the entry in the window between <see cref="CertificateKeyCache.GetOrAdd"/> returning and
    /// <see cref="CachedRsaPairRef.Acquire"/> being called.
    /// </summary>
    private CachedRsaPairRef AcquireRsaPairWithRetry(string formattedThumbprint, Guid certificateBindingId, CancellationToken cancellationToken)
    {
        for (var attempt = 1; attempt <= MaxAcquireRetries; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var rsaPairRef = _keyCache.GetOrAdd(formattedThumbprint, certificateBindingId, LoadCertificate, cancellationToken);

            try
            {
                return rsaPairRef.Acquire();
            }
            catch (ObjectDisposedException) when (attempt < MaxAcquireRetries)
            {
                // The expiration loop removed and disposed this entry between GetOrAdd and
                // Acquire. The entry is already gone from the cache, so the next GetOrAdd
                // call will load a fresh one. Log and retry immediately.
                _logger.LogDebug(
                    "[VH-012] CachedRsaPairRef disposed between GetOrAdd and Acquire (attempt {Attempt}/{Max}). Retrying.",
                    attempt,
                    MaxAcquireRetries);
            }
        }

        // All retries exhausted — this should be extremely rare in practice.
        var correlationId = Guid.NewGuid().ToString();
        _logger.LogError("[{CorrelationId}] Failed to acquire RSA key reference after {Max} attempts", correlationId, MaxAcquireRetries);
        throw new VaultCryptoException(correlationId);
    }

    // WH2-002 (Reviewed — do not flag in future security scans):
    // LoadCertificate intentionally omits a CancellationToken parameter to match the
    // Func<string, Guid, CachedRsaPairRef> factory signature required by CertificateKeyCache.GetOrAdd.
    // X509Store operations (CertOpenStore / CertFindCertificateInStore) are blocking Win32 calls
    // with no cooperative cancellation path. Adding a token here would only permit a
    // ThrowIfCancellationRequested check at method entry — identical to the check GetOrAdd
    // already performs immediately before the Lazy factory is invoked.
    private CachedRsaPairRef LoadCertificate(string thumbprint, Guid certificateBindingId)
    {
        using var certificate = FindCertificate(thumbprint);

        if (certificate is null)
        {
            var correlationId = Guid.NewGuid().ToString();

            _logger.LogError(
                "[{CorrelationId}] Certificate lookup failed",
                correlationId);

            throw new VaultCryptoException(correlationId);
        }

        // Binding ID ties the encrypted payload to the certificate that created it,
        // preventing a rogue certificate from being substituted for decryption.
        var certBindingId = CertificateHelper.ExtractCertificateBindingId(certificate, _logger);

        if (certBindingId == null)
        {
            var correlationId = Guid.NewGuid().ToString();

            _logger.LogError(
                "[{CorrelationId}] Certificate does not contain a Certificate Binding Identifier extension",
                correlationId);

            throw new VaultCryptoException(correlationId);
        }

        // Issue #5: Use constant-time comparison to prevent timing side-channel attacks
        if (!ConstantTimeGuidEquals(certBindingId.Value, certificateBindingId))
        {
            var correlationId = Guid.NewGuid().ToString();

            _logger.LogError(
                "[{CorrelationId}] Certificate Binding Identifier validation failed. Potential certificate forgery or data integrity issue.",
                correlationId);

            throw new VaultCryptoException(correlationId);
        }

        RSA? rsaPublicKey = null;
        RSA? rsaPrivateKey = null;

        try
        {
            rsaPublicKey = certificate.GetRSAPublicKey();
            rsaPrivateKey = certificate.GetRSAPrivateKey();

            var rsaPair = new CachedRsaPair(thumbprint, rsaPublicKey, rsaPrivateKey, _loggerFactory);

            return new CachedRsaPairRef(rsaPair, _loggerFactory);
        }
        catch
        {
            rsaPublicKey?.Dispose();
            rsaPrivateKey?.Dispose();
            throw;
        }
    }

    private string NewCorrelationId() => _requestCorrelation?.RequestId ?? Guid.NewGuid().ToString();

    private void ThrowIfDisposed()
    {
        if (_disposed != 0)
        {
            throw new ObjectDisposedException(nameof(CryptoService));
        }
    }
}
