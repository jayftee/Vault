// <copyright file="CertificateValidator.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Vault.Crypto.Enums;
using Vault.Crypto.Models;
using Vault.GuardClauses;

namespace Vault.Crypto.Services;

/// <summary>
/// Centralises certificate lookup and Vault-specific validation predicates so that
/// <see cref="CryptoService"/> and <see cref="CertificateManager"/> share a single
/// implementation instead of duplicating the same checks (RC-001 / RC-002 / RC-003).
/// <para>
/// This class is a pure inspector — it never takes or transfers ownership of a
/// certificate. Callers remain responsible for disposal on every code path.
/// </para>
/// </summary>
internal static class CertificateValidator
{
    /// <summary>
    /// Minimum RSA key size in bits accepted by Vault.
    /// </summary>
    internal const int MinimumRsaKeySizeBits = 2048;

    /// <summary>
    /// Locates a certificate by thumbprint in the specified store. The thumbprint is
    /// normalised internally via <see cref="CertificateHelper.NormalizeThumbprint"/>.
    /// Extra certificates returned by the store search are disposed before this method
    /// returns, preventing certificate handle leaks.
    /// </summary>
    /// <param name="thumbprint">The certificate thumbprint (will be normalised).</param>
    /// <param name="storeName">The certificate store name. Defaults to <see cref="StoreName.My"/>.</param>
    /// <param name="storeLocation">The certificate store location. Defaults to <see cref="StoreLocation.LocalMachine"/>.</param>
    /// <returns>
    /// The first matching <see cref="X509Certificate2"/>, or <see langword="null"/> if none
    /// was found. The caller owns disposal.
    /// </returns>
    /// <remarks>
    /// WH2-002 (Reviewed — do not flag in future security scans):
    /// This method does not accept a <see cref="System.Threading.CancellationToken"/> because
    /// <see cref="System.Security.Cryptography.X509Certificates.X509Store.Open"/> and
    /// <see cref="System.Security.Cryptography.X509Certificates.X509Certificate2Collection.Find"/>
    /// are Win32 <c>CertOpenStore</c> / <c>CertFindCertificateInStore</c> calls — blocking,
    /// synchronous, and unmanaged with no cooperative cancellation path. A token parameter
    /// could only be observed at method entry (ThrowIfCancellationRequested), which is
    /// already performed by callers before this method is invoked. The omission is intentional.
    /// </remarks>
    public static X509Certificate2? FindByThumbprint(
        string thumbprint,
        StoreName storeName = StoreName.My,
        StoreLocation storeLocation = StoreLocation.LocalMachine)
    {
        Guard.Against.NullOrWhiteSpace(thumbprint, nameof(thumbprint));

        var formattedThumbprint = CertificateHelper.NormalizeThumbprint(thumbprint);

        using var store = new X509Store(storeName, storeLocation);
        store.Open(OpenFlags.ReadOnly);

        var certificates = store.Certificates.Find(
            X509FindType.FindByThumbprint,
            formattedThumbprint,
            validOnly: false);

        if (certificates.Count == 0)
        {
            return null;
        }

        var certificate = certificates[0];

        // Dispose extra certificates to prevent handle leaks.
        for (int i = 1; i < certificates.Count; i++)
        {
            certificates[i]?.Dispose();
        }

        return certificate;
    }

    /// <summary>
    /// Returns <see langword="true"/> when the certificate's subject starts with
    /// <c>"CN=Vault:"</c> (case-insensitive).
    /// </summary>
    /// <param name="certificate">The certificate to inspect.</param>
    /// <returns><see langword="true"/> if the subject matches the Vault naming pattern.</returns>
    public static bool HasVaultSubjectPattern(X509Certificate2 certificate)
    {
        Guard.Against.Null(certificate, nameof(certificate));

        return certificate.SubjectName.Name?.StartsWith("CN=Vault:", StringComparison.OrdinalIgnoreCase) ?? false;
    }

    /// <summary>
    /// Returns <see langword="true"/> when the certificate's Enhanced Key Usage extension
    /// contains the specified Vault OID.
    /// </summary>
    /// <param name="certificate">The certificate to inspect.</param>
    /// <param name="vaultOid">The OID value that identifies Vault certificates.</param>
    /// <returns><see langword="true"/> if the EKU contains the Vault OID.</returns>
    public static bool HasVaultOid(X509Certificate2 certificate, string vaultOid)
    {
        Guard.Against.Null(certificate, nameof(certificate));
        Guard.Against.NullOrWhiteSpace(vaultOid, nameof(vaultOid));

        foreach (var extension in certificate.Extensions)
        {
            if (extension is X509EnhancedKeyUsageExtension eku)
            {
                foreach (var oid in eku.EnhancedKeyUsages)
                {
                    if (oid.Value == vaultOid)
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Returns <see langword="true"/> when the certificate's Key Usage extension (if
    /// present) permits <see cref="X509KeyUsageFlags.KeyEncipherment"/> or
    /// <see cref="X509KeyUsageFlags.DataEncipherment"/>. If the extension is absent
    /// the check passes (the extension is optional per the Vault validation rules).
    /// </summary>
    /// <param name="certificate">The certificate to inspect.</param>
    /// <returns><see langword="true"/> if the key usage permits encryption or is absent.</returns>
    public static bool HasEncryptionKeyUsage(X509Certificate2 certificate)
    {
        Guard.Against.Null(certificate, nameof(certificate));

        foreach (var extension in certificate.Extensions)
        {
            if (extension is X509KeyUsageExtension keyUsage)
            {
                // Extension is present — it must permit encryption.
                return keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyEncipherment) ||
                       keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.DataEncipherment);
            }
        }

        // No Key Usage extension — pass by default.
        return true;
    }

    /// <summary>
    /// Runs the full Vault certificate validation pipeline and returns a result object.
    /// The caller decides what exception type and message to emit based on the
    /// <see cref="CertificateValidationResult.FailureReason"/>.
    /// <para>
    /// This method never throws on validation failure — it returns
    /// <see cref="CertificateValidationResult.IsValid"/> = <see langword="false"/> instead.
    /// It never disposes the certificate.
    /// </para>
    /// </summary>
    /// <param name="certificate">The certificate to validate.</param>
    /// <param name="vaultOid">The OID that identifies genuine Vault certificates.</param>
    /// <param name="clock">
    /// Optional factory that returns the current UTC time used for the validity-period check.
    /// Defaults to <see cref="DateTime.UtcNow"/> when <see langword="null"/>.
    /// <para>
    /// <b>Testability seam (CRYPTO-003):</b> injecting a fixed time lets unit tests exercise
    /// the expired and not-yet-valid code paths using any certificate, without having to
    /// generate real certificates whose <c>NotBefore</c>/<c>NotAfter</c> dates sit at specific
    /// points in time. Production callers should always pass <see langword="null"/>.
    /// </para>
    /// </param>
    /// <returns>A <see cref="CertificateValidationResult"/> describing the outcome.</returns>
    public static CertificateValidationResult Validate(X509Certificate2 certificate, string vaultOid, Func<DateTime>? clock = null)
    {
        Guard.Against.Null(certificate, nameof(certificate));
        Guard.Against.NullOrWhiteSpace(vaultOid, nameof(vaultOid));

        // 1. Validity period
        var now = (clock ?? (() => DateTime.UtcNow))();
        if (now < certificate.NotBefore || now > certificate.NotAfter)
        {
            return CertificateValidationResult.Failure(CertificateValidationFailure.NotWithinValidityPeriod);
        }

        // 2. Subject pattern
        if (!HasVaultSubjectPattern(certificate))
        {
            return CertificateValidationResult.Failure(CertificateValidationFailure.SubjectPatternMismatch);
        }

        // 3. RSA public key existence and size
        int keySizeBits = 0;
        using (var rsa = certificate.GetRSAPublicKey())
        {
            if (rsa == null)
            {
                return CertificateValidationResult.Failure(CertificateValidationFailure.MissingRsaPublicKey);
            }

            keySizeBits = rsa.KeySize;
        }

        if (keySizeBits < MinimumRsaKeySizeBits)
        {
            return CertificateValidationResult.Failure(CertificateValidationFailure.KeySizeBelowMinimum, keySizeBits);
        }

        // 4. Key usage permits encryption (if extension is present)
        if (!HasEncryptionKeyUsage(certificate))
        {
            return CertificateValidationResult.Failure(CertificateValidationFailure.KeyUsageNotPermitted, keySizeBits);
        }

        // 5. Vault OID
        if (!HasVaultOid(certificate, vaultOid))
        {
            return CertificateValidationResult.Failure(CertificateValidationFailure.MissingVaultOid, keySizeBits);
        }

        // 6. Private key
        if (!certificate.HasPrivateKey)
        {
            return CertificateValidationResult.Failure(CertificateValidationFailure.MissingPrivateKey, keySizeBits);
        }

        return CertificateValidationResult.Success(keySizeBits);
    }

    /// <summary>
    /// Performs an X.509 chain build and revocation check, returning the list of critical
    /// chain status flags found (non-empty list → caller should reject the certificate).
    /// <para>
    /// <see cref="X509ChainStatusFlags.UntrustedRoot"/> is intentionally excluded from the
    /// critical list because Vault certificates are self-signed — an untrusted root is the
    /// expected and accepted state. All other non-<see cref="X509ChainStatusFlags.NoError"/>
    /// statuses are treated as critical (VCS-087).
    /// </para>
    /// <para>
    /// This method is shared by both <see cref="CryptoService"/> and
    /// <see cref="CertificateManager"/> so that chain validation is not skipped on the
    /// PFX export path (BH2-005 fix).
    /// </para>
    /// </summary>
    /// <param name="certificate">The certificate whose chain to validate.</param>
    /// <param name="enableRevocationCheck">
    /// When <see langword="true"/>, online CRL/OCSP revocation is checked.
    /// When <see langword="false"/>, revocation is skipped (e.g. air-gapped environments).
    /// </param>
    /// <param name="revocationTimeoutSeconds">CRL/OCSP retrieval timeout in seconds.</param>
    /// <returns>
    /// An empty list when the chain is valid; a non-empty list of critical
    /// <see cref="X509ChainStatusFlags"/> string representations otherwise.
    /// </returns>
    internal static IReadOnlyList<string> GetCriticalChainErrors(
        X509Certificate2 certificate,
        bool enableRevocationCheck,
        int revocationTimeoutSeconds = 30)
    {
        Guard.Against.Null(certificate, nameof(certificate));

        using var chain = new X509Chain();

        chain.ChainPolicy.RevocationMode = enableRevocationCheck
            ? X509RevocationMode.Online
            : X509RevocationMode.NoCheck;

        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(revocationTimeoutSeconds);

        // Build the chain — result ignored; chain.ChainStatus is the authoritative source.
        chain.Build(certificate);

        var criticalErrors = new List<string>();

        foreach (var status in chain.ChainStatus)
        {
            // UntrustedRoot is expected for self-signed Vault certificates (VH-022, AR-012).
            // NoError is not an error.
            if (status.Status == X509ChainStatusFlags.UntrustedRoot ||
                status.Status == X509ChainStatusFlags.NoError)
            {
                continue;
            }

            // VCS-087: all other statuses are critical.
            criticalErrors.Add(status.Status.ToString());
        }

        return criticalErrors;
    }
}
