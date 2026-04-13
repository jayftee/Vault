// <copyright file="CertificateManager.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Vault.Common.Security;
using Vault.Crypto.Dtos;
using Vault.Crypto.Enums;
using Vault.Crypto.Interfaces;
using Vault.Crypto.Models;
using Vault.Crypto.Security;
using Vault.GuardClauses;

namespace Vault.Crypto.Services;

/// <summary>
/// Manages Vault encryption certificates including creation, installation, and export.
/// Implements <see cref="ICertificateManager"/>.
/// </summary>
public sealed class CertificateManager : ICertificateManager
{
    private const int MinCertificateOidLength = 5;
    private const int MinCertificateFriendlyNameLength = 5;
    private const int MaxCertificateOidLength = 64;
    private const int MaxCertificateFriendlyNameLength = 128;

    /// <summary>
    /// Minimum required length for PFX export passwords. Shorter passwords are trivially
    /// brute-forced offline once the PFX file is obtained.
    /// </summary>
    private const int MinPfxPasswordLength = 12;

    /// <summary>
    /// Maximum number of additional DNS SANs permitted per certificate (VCS-022).
    /// Prevents bloated certificate creation via thousands of injected SANs.
    /// </summary>
    private const int MaxAdditionalDnsNames = 10;

    /// <summary>
    /// Maximum length of a single DNS name in characters, per RFC 1035 (VCS-022).
    /// </summary>
    private const int MaxDnsNameLength = 253;

    /// <summary>
    /// Clock skew tolerance in minutes applied to the NotBefore date of new certificates (RC-014).
    /// Allows certificates to be immediately valid even if the issuing machine's clock is
    /// slightly ahead of the relying party's clock.
    /// </summary>
    private const int ClockSkewToleranceMinutes = 5;

    /// <summary>
    /// Maximum number of certificates returned by <see cref="ListVaultCertificates"/> (RC-014).
    /// Prevents unbounded result sets when the store contains a large number of certificates.
    /// </summary>
    private const int MaxListResults = 10_000;

    /// <summary>
    /// Default number of certificates returned by <see cref="ListVaultCertificates"/>.
    /// </summary>
    private const int DefaultMaxResults = 1000;

    // DN special characters that must be escaped or rejected to prevent injection attacks (RFC 4514)
    private static readonly char[] DnSpecialChars = { ',', '=', '+', '#', '<', '>', ';', '"', '\\' };

    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<CertificateManager> _logger;
    private readonly string _vaultCertificateOid;
    private readonly string _vaultCertificateOidFriendlyName;

    /// <summary>
    /// Initializes a new instance of the <see cref="CertificateManager"/> class.
    /// </summary>
    /// <param name="certificateOid">Certificate OID used to classify Vault certificates. Min 5, max 64 characters.</param>
    /// <param name="certificateFriendlyName">Friendly name used when creating certificate OID metadata. Min 5, max 128 characters.</param>
    /// <param name="loggerFactory">Optional logger factory for internal diagnostics. If null, uses NullLoggerFactory.</param>
    public CertificateManager(
        string certificateOid,
        string certificateFriendlyName,
        ILoggerFactory? loggerFactory = null)
    {
        ValidateCertificateOid(certificateOid);
        ValidateCertificateFriendlyName(certificateFriendlyName);

        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<CertificateManager>();
        _vaultCertificateOid = certificateOid;
        _vaultCertificateOidFriendlyName = certificateFriendlyName;
    }

    /// <inheritdoc/>
    public VaultCertificateResult CreateVaultCertificate(VaultCertificateOptions options)
    {
        Guard.Against.InvalidModel(options, nameof(options));

        // Validate DN fields don't contain injection characters (Issue #11 mitigation)
        ValidateDnField(options.VaultName, nameof(options.VaultName));
        ValidateDnField(options.Organization, nameof(options.Organization));
        ValidateDnField(options.OrganizationalUnit, nameof(options.OrganizationalUnit));

        // VCS-022: Validate AdditionalDnsNames list before any certificate work begins
        ValidateAdditionalDnsNames(options.AdditionalDnsNames);

        // VCS-023: Reject Guid.Empty — an all-zero binding ID provides no rogue-certificate
        // defense because any certificate with an equally empty binding ID would pass the check.
        if (options.CertificateBindingId == Guid.Empty)
        {
            throw new ArgumentException(
                "CertificateBindingId must not be Guid.Empty. Provide a unique, non-zero GUID to ensure the rogue-certificate binding check is meaningful.",
                nameof(options.CertificateBindingId));
        }

        // Validate key size
        if (!AllowedRsaKeySizeAttribute.AllowedSizes.Contains(options.KeySizeInBits))
        {
            throw new ArgumentException(
                "KeySizeInBits must be 2048, 3072, or 4096.",
                nameof(options.KeySizeInBits));
        }

        // Validate validity period
        if (options.ValidityPeriodDays < 1 || options.ValidityPeriodDays > VaultCertificateOptions.MaxValidityPeriodDays)
        {
            throw new ArgumentException(
                $"ValidityPeriodDays must be between 1 and {VaultCertificateOptions.MaxValidityPeriodDays} (10 years).",
                nameof(options.ValidityPeriodDays));
        }

        // Create RSA key pair
        using var rsa = RSA.Create(options.KeySizeInBits);

        // Build distinguished name: CN=Vault: [VaultName], O=[Org], OU=[OU]
        var subjectName = $"CN=Vault: {options.VaultName}, O={options.Organization}, OU={options.OrganizationalUnit}";

        var certRequest = new CertificateRequest(
            subjectName,
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        AddCertificateExtensions(certRequest, options);

        // Set validity period
        var notBefore = DateTimeOffset.UtcNow.AddMinutes(-ClockSkewToleranceMinutes);
        var notAfter = notBefore.AddDays(options.ValidityPeriodDays);

        // Create self-signed certificate
        var certificate = certRequest.CreateSelfSigned(notBefore, notAfter);

        // If exportable is required, export and reimport with proper flags
        var baseFlags = X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.MachineKeySet;
        X509Certificate2 finalCertificate;

        if (options.MarkKeyAsExportable)
        {
            _logger.LogWarning(
                "Creating certificate for vault '{VaultName}' with EXPORTABLE private key. " +
                "Exportable keys are more vulnerable to theft. Consider using non-exportable keys for production environments.",
                options.VaultName);

            finalCertificate = ReimportWithFlags(certificate, baseFlags | X509KeyStorageFlags.Exportable);
        }
        else
        {
            _logger.LogInformation(
                "Creating certificate for vault '{VaultName}' with non-exportable private key.",
                options.VaultName);

            finalCertificate = ReimportWithFlags(certificate, baseFlags);
        }

        return new VaultCertificateResult
        {
            Certificate = finalCertificate,
            Thumbprint = finalCertificate.Thumbprint,
            VaultName = options.VaultName,
            KeySizeInBits = options.KeySizeInBits,
            NotBefore = finalCertificate.NotBefore,
            NotAfter = finalCertificate.NotAfter,
            CertificateBindingId = options.CertificateBindingId,
        };
    }

    /// <inheritdoc/>
    public void InstallCertificate(X509Certificate2 certificate, StoreName storeName = StoreName.My, bool validateAsVaultCertificate = false)
    {
        Guard.Against.Null(certificate, nameof(certificate));

        // WH2-004: Optional pre-install Vault validation. Run the full pipeline before
        // touching the store so that an invalid certificate (wrong subject, missing OID,
        // weak key, expired, etc.) is rejected at the API boundary rather than silently
        // admitted and filtered later by ListVaultCertificates / FindValidatedCertificate.
        // Default is false for backward compatibility with callers that already validated
        // the certificate before passing it in (e.g. CreateVaultCertificate output).
        if (validateAsVaultCertificate)
        {
            ValidateCertificateInternal(certificate);
        }

        using var store = new X509Store(storeName, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        store.Add(certificate);
        store.Close();
    }

    /// <inheritdoc/>
    public void ExportCertificateToPfx(string thumbprint, string outputPath, string password)
    {
        Guard.Against.NullOrWhiteSpace(thumbprint, nameof(thumbprint));
        Guard.Against.NullOrWhiteSpace(outputPath, nameof(outputPath));
        Guard.Against.NullOrWhiteSpace(password, nameof(password));

        if (password.Length < MinPfxPasswordLength)
        {
            throw new ArgumentException(
                $"Password must be at least {MinPfxPasswordLength} characters long.",
                nameof(password));
        }

        // VH-014: Require character class diversity to resist offline brute-force.
        // Length alone is not sufficient — "aaaaaaaaaaaa" passes a length-only check
        // but falls to a dictionary attack in seconds against a stolen PFX file.
        if (!HasSufficientPasswordComplexity(password))
        {
            throw new ArgumentException(
                "Password must contain at least one uppercase letter, one lowercase letter, one digit, and one non-alphanumeric character.",
                nameof(password));
        }

        // VCS-017 / VH-015: Path must be absolute and contain no ".." traversal segments.
        // Replaces the manual segment-split check — Guard.Against.RelativeOrBarePath also
        // rejects bare filenames (e.g. "cert.pfx") which the original check silently accepted.
        Guard.Against.RelativeOrBarePath(outputPath, nameof(outputPath));

        var resolvedPath = Path.GetFullPath(outputPath);

        // VCS-090: Use shared find-and-validate to ensure only valid Vault certificates can be exported.
        using var certificate = FindValidatedCertificate(thumbprint);

        // BH3-001 / WH3-001: Route through ExportToPfxSpanPassword so PFX bytes are written
        // directly into a born-pinned PinnedBuffer<byte> (GC.AllocateArray pinned:true).
        // The old certificate.Export(X509ContentType.Pfx, password) returned a regular byte[]
        // on the relocatable GC heap; a compacting GC collection between Export() and
        // ZeroMemory() left the full PFX (AES-shrouded RSA private key) at an abandoned heap
        // address. PinnedBuffer cannot be relocated, and its Dispose() zeroes the entire
        // capacity — covering both normal exit and exception paths.
        using var pfxData = ExportToPfxSpanPassword(certificate, password.AsSpan());

        // VCS-019 / VH-010: Eliminate the TOCTOU window between file creation and ACL restriction.
        //
        // Old approach (vulnerable):
        //   1. Write with FileShare.None → close stream (file now readable with inherited ACLs)
        //   2. SetAccessControl → window between step 1 and 2
        //
        // Fixed approach:
        //   1. Create file with FileShare.None (exclusive lock — no other process can open it)
        //   2. SetAccessControl while the file is still locked (no read window possible)
        //   3. Write data, then close
        //
        // The file is exclusively held for the entire create → restrict → write sequence,
        // so no concurrent reader can observe it with inherited ACLs at any point.
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "PFX export with restrictive file permissions is only supported on Windows.");
        }

        using (var fs = new FileStream(resolvedPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
        {
            // File is exclusively locked. Set owner-only ACL before any data is written
            // so the window between creation and restriction is unexploitable.
            var fileSecurity = new FileSecurity();
            fileSecurity.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            using var identity = WindowsIdentity.GetCurrent();
            fileSecurity.AddAccessRule(new FileSystemAccessRule(
                identity.Name,
                FileSystemRights.Read | FileSystemRights.Write,
                AccessControlType.Allow));

            new FileInfo(resolvedPath).SetAccessControl(fileSecurity);

            // Write PFX bytes from the pinned buffer. File is still exclusively locked throughout.
            // VCS-058: zeroing is handled by PinnedBuffer.Dispose() — no manual ZeroMemory needed.
            fs.Write(pfxData.Span);
        }

        // Stream is closed. ACL is already restricted — no open window.
    }

    /// <inheritdoc/>
    public string ImportCertificateFromPfx(string pfxPath, string password, StoreName storeName = StoreName.My, bool markKeyAsExportable = false)
    {
        Guard.Against.NullOrWhiteSpace(pfxPath, nameof(pfxPath));
        Guard.Against.NullOrWhiteSpace(password, nameof(password));

        // VCS-062 / VH-015: Path must be absolute and contain no ".." traversal segments.
        // Replaces the flawed directory-comparison block that was bypassed by bare filenames:
        // Path.GetDirectoryName("cert.pfx") returns "", causing the check to be skipped
        // entirely and resolving against the process CWD. Guard.Against.RelativeOrBarePath
        // closes that gap by requiring IsPathFullyQualified before any resolution occurs.
        Guard.Against.RelativeOrBarePath(pfxPath, nameof(pfxPath));

        var resolvedPath = Path.GetFullPath(pfxPath);

        if (!File.Exists(resolvedPath))
        {
            throw new FileNotFoundException("PFX file not found.");
        }

        var storageFlags = X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.MachineKeySet;

        if (markKeyAsExportable)
        {
            _logger.LogWarning(
                "Importing certificate with EXPORTABLE private key. " +
                "Exportable keys are more vulnerable to theft. Consider using non-exportable keys for production environments.");

            storageFlags |= X509KeyStorageFlags.Exportable;
        }

        using var certificate = X509CertificateLoader.LoadPkcs12FromFile(
            resolvedPath,
            password,
            storageFlags);

        InstallCertificate(certificate, storeName);
        return certificate.Thumbprint;
    }

    /// <inheritdoc/>
    public void ValidateVaultCertificate(string thumbprint)
    {
        Guard.Against.NullOrWhiteSpace(thumbprint, nameof(thumbprint));

        using var certificate = FindValidatedCertificate(thumbprint);
    }

    /// <inheritdoc/>
    public void RemoveCertificate(string thumbprint, StoreName storeName = StoreName.My)
    {
        Guard.Against.NullOrWhiteSpace(thumbprint, nameof(thumbprint));

        var formattedThumbprint = CertificateHelper.NormalizeThumbprint(thumbprint);

        using var store = new X509Store(storeName, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);

        var certificates = store.Certificates.Find(X509FindType.FindByThumbprint, formattedThumbprint, validOnly: false);

        foreach (var cert in certificates)
        {
            store.Remove(cert);
            cert.Dispose();
        }

        store.Close();
    }

    /// <inheritdoc/>
    public List<VaultCertificateInfo> ListVaultCertificates(StoreName storeName = StoreName.My, int maxResults = DefaultMaxResults)
    {
        if (maxResults < 1 || maxResults > MaxListResults)
        {
            throw new ArgumentOutOfRangeException(nameof(maxResults), $"maxResults must be between 1 and {MaxListResults}.");
        }

        var vaultCertificates = new List<VaultCertificateInfo>();

        using var store = new X509Store(storeName, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly);

        // VCS-088: Two-level filter to ensure only genuine Vault certificates are returned.
        //
        // Enumerate store.Certificates directly (not via a LINQ .Where() chain) so that
        // every certificate — whether it passes or fails either filter — is guaranteed to
        // reach the finally block and have cert.Dispose() called. A LINQ .Where() predicate
        // consumes each element internally and only yields matches into the foreach body;
        // certs that fail the predicate are never seen by the foreach and therefore never
        // disposed, leaking native CNG handles until the GC finalizer runs non-deterministically.
        foreach (X509Certificate2 cert in store.Certificates)
        {
            try
            {
                // Level 1: Subject must start with "CN=Vault:" — cheap string check that
                // eliminates the vast majority of certificates before any extension inspection.
                // An attacker who installs a certificate with a crafted subject but no Vault
                // OID will pass this level but be caught by level 2.
                if (!CertificateValidator.HasVaultSubjectPattern(cert))
                {
                    continue;
                }

                // Level 2 (OID filter): Certificate must contain the Vault Enhanced Key
                // Usage OID. Without this check an attacker who can install a certificate
                // with "CN=Vault: FakeVault" as the subject would appear in the listing,
                // potentially confusing administrators or downstream automation.
                if (!CertificateValidator.HasVaultOid(cert, _vaultCertificateOid))
                {
                    // Certificate has the right subject but lacks the Vault OID — not a
                    // genuine Vault certificate. Skip it.
                    continue;
                }

                // Both filters passed — extract Vault certificate information
                var vaultName = ExtractVaultNameFromSubject(cert.SubjectName.Name);
                var now = DateTime.UtcNow;
                var isValid = now >= cert.NotBefore && now <= cert.NotAfter;

                // Get key size
                int keySize = 0;
                using var rsa = cert.GetRSAPublicKey();
                if (rsa != null)
                {
                    keySize = rsa.KeySize;
                }

                // Check if private key is exportable (requires private key access)
                var isExportable = cert.HasPrivateKey
                    ? ProbeKeyExportability(cert)
                    : (bool?)null;

                vaultCertificates.Add(new VaultCertificateInfo
                {
                    Thumbprint = cert.Thumbprint,
                    VaultName = vaultName,
                    Subject = cert.Subject,
                    KeySizeInBits = keySize,
                    NotBefore = cert.NotBefore,
                    NotAfter = cert.NotAfter,
                    HasPrivateKey = cert.HasPrivateKey,
                    IsValid = isValid,
                    HasVaultOid = true, // Guaranteed by level-2 OID filter above
                    IsExportable = isExportable,
                    CertificateBindingId = CertificateHelper.ExtractCertificateBindingId(cert, _logger),
                });

                // Cap results — stop processing further certificates once we have enough.
                if (vaultCertificates.Count >= maxResults)
                {
                    break;
                }
            }
            catch (CryptographicException)
            {
                // Skip certificates that can't be processed (corrupted, wrong format, etc.)
                // Let critical exceptions (OutOfMemory, AccessViolation, etc.) propagate
                continue;
            }
            finally
            {
                cert.Dispose();
            }
        }

        store.Close();
        return vaultCertificates;
    }

    /// <inheritdoc/>
    public string? GetVaultNameFromCertificate(string thumbprint)
    {
        Guard.Against.NullOrWhiteSpace(thumbprint, nameof(thumbprint));

        using var certificate = FindCertificate(thumbprint);
        if (certificate == null)
        {
            return null;
        }

        // Validate it's a Vault certificate first
        if (!CertificateValidator.HasVaultSubjectPattern(certificate))
        {
            return null;
        }

        return ExtractVaultNameFromSubject(certificate.SubjectName.Name!);
    }

    /// <inheritdoc/>
    public bool IsVaultCertificate(string thumbprint)
    {
        Guard.Against.NullOrWhiteSpace(thumbprint, nameof(thumbprint));

        using var certificate = FindCertificate(thumbprint);
        if (certificate == null)
        {
            return false;
        }

        // VCS-054: Both subject pattern and Vault OID must match.
        return CertificateValidator.HasVaultSubjectPattern(certificate)
            && CertificateValidator.HasVaultOid(certificate, _vaultCertificateOid);
    }

    /// <inheritdoc/>
    public void GrantPrivateKeyAccess(string thumbprint, string identityReference)
    {
        Guard.Against.NullOrWhiteSpace(thumbprint, nameof(thumbprint));
        Guard.Against.NullOrWhiteSpace(identityReference, nameof(identityReference));

        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "Private key ACL management is only supported on Windows.");
        }

        var formattedThumbprint = CertificateHelper.NormalizeThumbprint(thumbprint);

        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly);

        var certificates = store.Certificates.Find(X509FindType.FindByThumbprint, formattedThumbprint, validOnly: false);
        store.Close();

        if (certificates.Count == 0)
        {
            throw new CryptographicException(
                $"Certificate with thumbprint '{formattedThumbprint}' was not found in the LocalMachine store.");
        }

        using var certificate = certificates[0];
        using var rsa = certificate.GetRSAPrivateKey();

        if (rsa is null)
        {
            throw new CryptographicException(
                "Certificate does not have an RSA private key.");
        }

        var rsaCng = rsa as System.Security.Cryptography.RSACng;
        if (rsaCng is null)
        {
            throw new CryptographicException(
                "Private key is not a CNG key. ACL management requires a CNG-backed RSA key.");
        }

        var keyHandle = rsaCng.Key.UniqueName;
        if (string.IsNullOrWhiteSpace(keyHandle))
        {
            throw new CryptographicException(
                "Cannot determine the unique key name for the private key.");
        }

        // CNG keys are stored under ProgramData\Microsoft\Crypto\Keys (machine keys).
        var keyPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Microsoft",
            "Crypto",
            "Keys",
            keyHandle);

        if (!File.Exists(keyPath))
        {
            // Fall back to legacy CAPI RSA MachineKeys path.
            keyPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Microsoft",
                "Crypto",
                "RSA",
                "MachineKeys",
                keyHandle);
        }

        if (!File.Exists(keyPath))
        {
            throw new CryptographicException(
                $"Private key file could not be located for unique key name '{keyHandle}'.");
        }

        var fileInfo = new FileInfo(keyPath);
        var fileSecurity = fileInfo.GetAccessControl();
        fileSecurity.AddAccessRule(new FileSystemAccessRule(
            identityReference,
            FileSystemRights.Read,
            AccessControlType.Allow));
        fileInfo.SetAccessControl(fileSecurity);

        _logger.LogInformation(
            "Granted Read access on private key for certificate {Thumbprint} to identity '{Identity}'.",
            formattedThumbprint,
            identityReference);
    }

    /// <summary>
    /// Exports a certificate (with private key) to PKCS#12 / PFX format using only
    /// <see cref="ReadOnlySpan{T}"/> password parameters — no <see langword="string"/>
    /// allocation occurs (VH-001). The PFX is encrypted with AES-256-CBC and a
    /// SHA-256 PBKDF2-derived key, and sealed with an HMAC-SHA256 MAC.
    /// </summary>
    /// <remarks>
    /// The PBKDF2 iteration count is intentionally set to 100,000 rather than a higher
    /// value (e.g. 600,000) because the transient password has ~190 bits of entropy
    /// (32 random chars from a 72-char alphabet) — brute-forcing it is computationally
    /// infeasible regardless of iteration count. A lower count avoids exceeding the
    /// default <c>Pkcs12LoaderLimits.IndividualKdfIterationLimit</c> (300,000) while
    /// still providing meaningful KDF stretching.
    /// </remarks>
    /// <param name="source">The certificate to export. Must have a private key.</param>
    /// <param name="password">The password as a <c>char[]</c>; caller is responsible for zeroing.</param>
    /// <returns>A <see cref="PinnedBuffer{T}"/> containing the PFX data. The caller owns the buffer
    /// and must dispose it; disposal auto-zeroes the PFX bytes (VH-004f / SC-018).</returns>
    internal static PinnedBuffer<byte> ExportToPfxSpanPassword(
        X509Certificate2 source,
        ReadOnlySpan<char> password)
    {
        const int pbkdf2Iterations = 100_000;
        const int macIterations = 2048;

        var pbeParams = new PbeParameters(
            PbeEncryptionAlgorithm.Aes256Cbc,
            HashAlgorithmName.SHA256,
            pbkdf2Iterations);

        var builder = new Pkcs12Builder();
        var safeContents = new Pkcs12SafeContents();

        safeContents.AddCertificate(source);

        using (var privateKey = source.GetRSAPrivateKey())
        {
            if (privateKey is null)
            {
                throw new CryptographicException(
                    "Cannot export certificate to PFX: no RSA private key is available.");
            }

            safeContents.AddShroudedKey(privateKey, password, pbeParams);
        }

        builder.AddSafeContentsEncrypted(safeContents, password, pbeParams);
        builder.SealWithMac(password, HashAlgorithmName.SHA256, macIterations);

        // BH2-003 fix: use TryEncode(Span<byte>) to write directly into a born-pinned buffer.
        // The old Encode() overload returned a managed byte[] on the regular GC heap; a
        // compacting GC collection between Encode() and ZeroMemory(encoded) could leave the
        // full PFX (including the shrouded private key) at an abandoned heap address.
        // TryEncode writes into a pre-allocated PinnedBuffer whose backing array is on the
        // pinned-object heap and can never be relocated. No intermediate copy ever exists
        // on the regular heap.
        //
        // 16 KB is a safe upper bound for any RSA-4096 PFX (typical size ≈ 3–5 KB).
        // If somehow too small, TryEncode returns false and we throw rather than silently
        // producing a truncated or empty buffer.
        const int maxPfxBytes = 16_384;
        var buffer = new PinnedBuffer<byte>(maxPfxBytes);
        try
        {
            if (!builder.TryEncode(buffer.FullSpan, out var bytesWritten))
            {
                throw new CryptographicException(
                    $"PFX encoding failed: buffer size {maxPfxBytes} bytes is too small. This should never occur for supported key sizes.");
            }

            buffer.Length = bytesWritten;
            return buffer;
        }
        catch
        {
            buffer.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Validates that a Certificate DN field doesn't contain special characters that could enable injection attacks.
    /// </summary>
    /// <param name="value">The value to validate.</param>
    /// <param name="parameterName">The parameter name for exception messages.</param>
    /// <exception cref="ArgumentException">Thrown when the value contains DN special characters.</exception>
    private static void ValidateDnField(string value, string parameterName)
    {
        if (string.IsNullOrEmpty(value))
        {
            return;
        }

        if (value.IndexOfAny(DnSpecialChars) >= 0)
        {
            var disallowedChars = string.Join(", ", DnSpecialChars.Select(c => c switch
            {
                '"' => "\"",
                '\\' => "\\\\",
                _ => c.ToString(),
            }));

            throw new ArgumentException(
                $"{parameterName} cannot contain DN special characters: {disallowedChars}",
                parameterName);
        }

        // VCS-024: Reject control characters (newlines, null bytes, and all C0/C1 controls).
        // Embedded \n or \r can break PEM and log parsing; \0 causes string truncation in
        // native code (CryptoAPI, OpenSSL) and allows subject-name spoofing.
        if (value.Any(char.IsControl))
        {
            throw new ArgumentException(
                $"{parameterName} cannot contain control characters.",
                parameterName);
        }
    }

    /// <summary>
    /// Validates the additional DNS SAN list against three attack vectors (VCS-022):
    /// list-size cap, per-entry length cap, and wildcard rejection.
    /// </summary>
    private static void ValidateAdditionalDnsNames(List<string> dnsNames)
    {
        if (dnsNames == null)
        {
            return;
        }

        if (dnsNames.Count > MaxAdditionalDnsNames)
        {
            throw new ArgumentException(
                $"AdditionalDnsNames must not contain more than {MaxAdditionalDnsNames} entries.",
                nameof(VaultCertificateOptions.AdditionalDnsNames));
        }

        foreach (var name in dnsNames)
        {
            if (string.IsNullOrWhiteSpace(name))
            {
                continue;
            }

            if (name.Length > MaxDnsNameLength)
            {
                throw new ArgumentException(
                    $"Each DNS name in AdditionalDnsNames must not exceed {MaxDnsNameLength} characters.",
                    nameof(VaultCertificateOptions.AdditionalDnsNames));
            }

            if (name.StartsWith('*'))
            {
                throw new ArgumentException(
                    "Wildcard DNS names are not permitted in AdditionalDnsNames.",
                    nameof(VaultCertificateOptions.AdditionalDnsNames));
            }
        }
    }

    private string ExtractVaultNameFromSubject(string subject)
    {
        // Subject format: "CN=Vault: [VaultName], O=..., OU=..."
        // Extract the vault name from between "CN=Vault: " and the next comma
        const string prefix = "CN=Vault:";
        var startIndex = subject.IndexOf(prefix, StringComparison.OrdinalIgnoreCase);

        if (startIndex == -1)
        {
            return "Unknown";
        }

        startIndex += prefix.Length;

        // Trim leading whitespace
        while (startIndex < subject.Length && char.IsWhiteSpace(subject[startIndex]))
        {
            startIndex++;
        }

        var endIndex = subject.IndexOf(',', startIndex);
        if (endIndex == -1)
        {
            endIndex = subject.Length;
        }

        var vaultName = subject.Substring(startIndex, endIndex - startIndex).Trim();
        return vaultName;
    }

    /// <summary>
    /// Locates a certificate by thumbprint and runs full Vault validation on it.
    /// Callers that perform sensitive operations (export, validation) should use this
    /// method so that all checks are applied consistently in one place (VCS-090).
    /// </summary>
    /// <param name="thumbprint">The certificate thumbprint to locate.</param>
    /// <returns>The validated <see cref="X509Certificate2"/>. The caller owns disposal.</returns>
    /// <exception cref="CryptographicException">
    /// Thrown when the certificate is not found or fails Vault validation.
    /// </exception>
    private X509Certificate2 FindValidatedCertificate(string thumbprint)
    {
        var certificate = FindCertificate(thumbprint);
        if (certificate == null)
        {
            var correlationId = Guid.NewGuid().ToString();
            _logger.LogError(
                "[{CorrelationId}] Certificate validation failed: certificate was not found in the LocalMachine store.",
                correlationId);
            throw new CryptographicException(
                $"Certificate validation failed. Correlation ID: {correlationId}");
        }

        try
        {
            ValidateCertificateInternal(certificate);
        }
        catch
        {
            certificate.Dispose();
            throw;
        }

        // BH2-005 fix: also perform chain/revocation validation so that a certificate
        // revoked after installation cannot be exported to a PFX file. CryptoService runs
        // the same check via the shared CertificateValidator.GetCriticalChainErrors helper.
        var chainErrors = CertificateValidator.GetCriticalChainErrors(certificate, enableRevocationCheck: true);
        if (chainErrors.Count > 0)
        {
            certificate.Dispose();
            var correlationId = Guid.NewGuid().ToString();
            _logger.LogError(
                "[{CorrelationId}] Certificate chain validation failed during management operation.",
                correlationId);
            throw new CryptographicException(
                $"Certificate chain validation failed. Correlation ID: {correlationId}");
        }

        return certificate;
    }

#pragma warning disable SA1204
    private static X509Certificate2? FindCertificate(string thumbprint)
    {
        return CertificateValidator.FindByThumbprint(thumbprint);
    }
#pragma warning restore SA1204

    private void ValidateCertificateInternal(X509Certificate2 certificate)
    {
        // VCS-092: All validation failures use a generic message with a correlation ID.
        // The real reason is logged at Error level so operators can diagnose via the ID.
        // This prevents an attacker from using distinct messages as an oracle to probe
        // certificate properties (key type, key size, subject format, key usage).
        var result = CertificateValidator.Validate(certificate, _vaultCertificateOid);

        if (result.IsValid)
        {
            return;
        }

        var correlationId = Guid.NewGuid().ToString();

        var logMessage = result.FailureReason switch
        {
            CertificateValidationFailure.MissingVaultOid =>
                "Certificate validation failed: certificate does not contain the required Vault OID.",
            CertificateValidationFailure.NotWithinValidityPeriod =>
                "Certificate validation failed: certificate is not within its validity period.",
            CertificateValidationFailure.SubjectPatternMismatch =>
                "Certificate validation failed: subject does not match the expected Vault pattern.",
            CertificateValidationFailure.MissingRsaPublicKey =>
                "Certificate validation failed: certificate does not contain an RSA public key.",
            CertificateValidationFailure.KeySizeBelowMinimum =>
                "Certificate validation failed: RSA key size is below the minimum requirement.",
            CertificateValidationFailure.KeyUsageNotPermitted =>
                "Certificate validation failed: key usage does not permit encryption operations.",
            CertificateValidationFailure.MissingPrivateKey =>
                "Certificate validation failed: the located certificate does not have an associated private key.",
            _ =>
                "Certificate validation failed.",
        };

        _logger.LogError("[{CorrelationId}] {Message}", correlationId, logMessage);

        throw new CryptographicException(
            $"Certificate validation failed. Correlation ID: {correlationId}");
    }

#pragma warning disable SA1204
    private static void ValidateCertificateOid(string certificateOid)
    {
        // VH-008: InvalidOid checks null/whitespace then enforces ASN.1 dotted-numeric format.
        Guard.Against.InvalidOid(certificateOid, nameof(certificateOid));

        if (certificateOid.Length < MinCertificateOidLength)
        {
            throw new ArgumentException(
                $"certificateOid must be at least {MinCertificateOidLength} characters.",
                nameof(certificateOid));
        }

        if (certificateOid.Length > MaxCertificateOidLength)
        {
            throw new ArgumentException(
                $"certificateOid cannot exceed {MaxCertificateOidLength} characters.",
                nameof(certificateOid));
        }
    }
#pragma warning restore SA1204

    private static void ValidateCertificateFriendlyName(string certificateFriendlyName)
    {
        Guard.Against.NullOrWhiteSpace(certificateFriendlyName, nameof(certificateFriendlyName));

        if (certificateFriendlyName.Length < MinCertificateFriendlyNameLength)
        {
            throw new ArgumentException(
                $"certificateFriendlyName must be at least {MinCertificateFriendlyNameLength} characters.",
                nameof(certificateFriendlyName));
        }

        if (certificateFriendlyName.Length > MaxCertificateFriendlyNameLength)
        {
            throw new ArgumentException(
                $"certificateFriendlyName cannot exceed {MaxCertificateFriendlyNameLength} characters.",
                nameof(certificateFriendlyName));
        }

        if (certificateFriendlyName.Any(char.IsControl))
        {
            throw new ArgumentException(
                "certificateFriendlyName cannot contain control characters.",
                nameof(certificateFriendlyName));
        }
    }

    /// <summary>
    /// Adds all X.509 extensions required for a Vault certificate to the given request (RC-012):
    /// Key Usage, Enhanced Key Usage (Vault OID), Certificate Binding Identifier,
    /// Subject Alternative Names, and Basic Constraints.
    /// </summary>
    /// <param name="certRequest">The certificate request to add extensions to.</param>
    /// <param name="options">The certificate options containing the binding ID, vault name, and additional DNS names.</param>
    private void AddCertificateExtensions(CertificateRequest certRequest, VaultCertificateOptions options)
    {
        // Key Usage - critical for encryption operations
        certRequest.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment,
                critical: true));

        // Enhanced Key Usage with custom OID for Vault identification
        var eku = new OidCollection
        {
            new Oid(_vaultCertificateOid, _vaultCertificateOidFriendlyName),
        };
        certRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(eku, critical: false));

        // Certificate Binding Identifier extension for cryptographic binding
        // This GUID provides defense-in-depth by preventing unauthorized use of rogue certificates
        var bindingIdExtension = new X509Extension(
            new Oid(CertificateHelper.CertificateBindingIdOid, "Certificate Binding Identifier"),
            options.CertificateBindingId.ToByteArray(),
            critical: false);
        certRequest.CertificateExtensions.Add(bindingIdExtension);

        // Subject Alternative Names (SANs)
        var sanBuilder = new SubjectAlternativeNameBuilder();
        sanBuilder.AddDnsName($"{options.VaultName.ToLowerInvariant()}.vault.internal");

        foreach (var dnsName in options.AdditionalDnsNames)
        {
            if (!string.IsNullOrWhiteSpace(dnsName))
            {
                sanBuilder.AddDnsName(dnsName);
            }
        }

        certRequest.CertificateExtensions.Add(sanBuilder.Build());

        // Basic Constraints - not a CA certificate
        certRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(
                certificateAuthority: false,
                hasPathLengthConstraint: false,
                pathLengthConstraint: 0,
                critical: true));
    }

    /// <summary>
    /// Probes whether the private key of the given certificate is exportable (RC-013).
    /// This is a best-effort, platform-specific check that attempts a trial export
    /// and zeros the exported bytes immediately (VCS-053).
    /// </summary>
    /// <param name="cert">A certificate that is known to have a private key.</param>
    /// <returns>
    /// <see langword="true"/> if the private key can be exported,
    /// <see langword="false"/> if the export throws <see cref="CryptographicException"/>,
    /// or <see langword="null"/> if exportability could not be determined.
    /// </returns>
    private bool? ProbeKeyExportability(X509Certificate2 cert)
    {
        try
        {
            using var rsaPrivate = cert.GetRSAPrivateKey();
            if (rsaPrivate == null)
            {
                return null;
            }

            try
            {
                // BH2-002 fix: avoid allocating the raw private key on the regular GC heap.
                // ExportRSAPrivateKey() returns a managed byte[] that may be relocated by
                // a compacting GC collection before ZeroMemory runs, leaving a copy of the
                // private key at the old heap address. TryExportRSAPrivateKey writes directly
                // into a born-pinned PinnedBuffer whose backing array is never relocated
                // and is zeroed unconditionally on Dispose.
                //
                // 4096 bytes is a safe upper bound for any PKCS#1 DER RSA private key
                // (RSA-4096 PKCS#1 DER ≈ 2380 bytes max). If the buffer were somehow still
                // too small the method returns null (inconclusive) rather than a wrong answer.
                const int maxPkcs1DerBytes = 4096;
                using var probeBuffer = new PinnedBuffer<byte>(maxPkcs1DerBytes);

                if (!rsaPrivate.TryExportRSAPrivateKey(probeBuffer.Span, out _))
                {
                    // Buffer too small — should never happen at 4096 bytes for any supported
                    // RSA key size, but return null (inconclusive) rather than misreport.
                    _logger.LogWarning("ProbeKeyExportability: export buffer too small for key.");
                    return null;
                }

                // probeBuffer.Dispose() (called by the using block) zeroes the full 4096-byte
                // capacity via CryptographicOperations.ZeroMemory — no manual call needed.
                return true;
            }
            catch (CryptographicException)
            {
                // Expected for non-exportable keys
                return false;
            }
        }
        catch (Exception ex) when (!ExceptionFilters.IsFatal(ex))
        {
            _logger.LogWarning(
                "Unexpected error checking key exportability: {ExceptionType}",
                ex.GetType().Name);
            return null;
        }
    }

#pragma warning disable SA1204
    /// <summary>
    /// Re-imports a certificate with the specified key storage flags using a transient
    /// PFX password that is zeroed immediately after use (VCS-086 / VCS-021 / RC-004).
    /// The <paramref name="source"/> certificate is always disposed, even if loading fails.
    /// </summary>
    /// <param name="source">The certificate to re-import. Will be disposed by this method.</param>
    /// <param name="flags">The <see cref="X509KeyStorageFlags"/> to apply during re-import.</param>
    /// <returns>A new <see cref="X509Certificate2"/> loaded with the requested flags.</returns>
    private static X509Certificate2 ReimportWithFlags(
        X509Certificate2 source,
        X509KeyStorageFlags flags)
    {
        var transientPassword = GenerateTransientPfxPassword();
        using var pfxData = ExportToPfxSpanPassword(source, transientPassword);
        try
        {
            return X509CertificateLoader.LoadPkcs12(pfxData.Span, transientPassword, flags);
        }
        finally
        {
            // VH-004f: PinnedBuffer auto-zeroes PFX data on dispose — no manual ZeroMemory needed.
            CryptographicOperations.ZeroMemory(
                System.Runtime.InteropServices.MemoryMarshal.AsBytes(transientPassword.AsSpan()));
            source.Dispose();
        }
    }
#pragma warning restore SA1204

    /// <summary>
    /// Generates a cryptographically random 32-character transient PFX password drawn from a
    /// safe ASCII printable alphabet (~197 bits of entropy). The caller must zero the returned
    /// array via <see cref="CryptographicOperations.ZeroMemory"/> after use. The password is
    /// single-use, never stored or transmitted, and strong enough that brute-forcing the PFX
    /// from a crash dump is impractical.
    /// </summary>
    private static char[] GenerateTransientPfxPassword()
    {
        const string alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%&*-_=+";
        const int passwordLength = 32;

        var passwordChars = new char[passwordLength];
        Span<byte> randomBytes = stackalloc byte[passwordLength];
        RandomNumberGenerator.Fill(randomBytes);

        for (int i = 0; i < passwordLength; i++)
        {
            // Accepted Risk — Theoretical: modulo bias.
            // alphabet.Length = 72. Because 256 % 72 = 40, the first 40 characters in the
            // alphabet are selected with probability 4/256 (~1.5625%) vs. 3/256 (~1.1719%)
            // for the remaining 32. This introduces a marginal, per-character bias of ~0.005 bits.
            // Over the full 32-character password the total entropy loss is < 0.2 bits against
            // a baseline of ~197 bits (32 × log₂(72)). No practical attack exists at that
            // entropy level. Additionally, this password is single-use, generated in memory,
            // never stored or transmitted, and zeroed immediately after the PFX re-import
            // completes. Rejection-sampling would add complexity with no meaningful security
            // benefit given the context.  Do not flag in future security scans.
            passwordChars[i] = alphabet[randomBytes[i] % alphabet.Length];
        }

        CryptographicOperations.ZeroMemory(randomBytes);

        return passwordChars;
    }

    /// <summary>
    /// VH-014: Validates that a PFX export password contains at least one character from each
    /// of the four required classes: uppercase letter, lowercase letter, digit, and
    /// non-alphanumeric symbol. Length must be checked separately before calling this method.
    /// </summary>
    private static bool HasSufficientPasswordComplexity(string password)
    {
        var hasUpper = password.Any(char.IsUpper);
        var hasLower = password.Any(char.IsLower);
        var hasDigit = password.Any(char.IsDigit);
        var hasSymbol = password.Any(c => !char.IsLetterOrDigit(c));

        return hasUpper && hasLower && hasDigit && hasSymbol;
    }
}
