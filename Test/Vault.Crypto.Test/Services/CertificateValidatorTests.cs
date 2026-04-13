// <copyright file="CertificateValidatorTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Vault.Crypto.Enums;
using Vault.Crypto.Models;
using Vault.Crypto.Services;
using Xunit;

namespace Vault.Crypto.Test.Tests;

/// <summary>
/// Tests for the <see cref="CertificateValidator"/> class, verifying each predicate and
/// the full <see cref="CertificateValidator.Validate"/> pipeline.
/// All tests use in-memory certificates — no certificate store access required.
/// </summary>
public class CertificateValidatorTests
{
    private const string VaultOid = "1.3.6.1.4.1.99999.1.1";
    private const string VaultOidFriendlyName = "Vault";

    // ─── HasVaultSubjectPattern ───────────────────────────────────────────

    /// <summary>
    /// Verifies that a certificate with the standard "CN=Vault:" subject prefix is accepted.
    /// </summary>
    [Fact]
    public void HasVaultSubjectPattern_WithVaultSubject_ReturnsTrue()
    {
        using var cert = CreateCert("CN=Vault: TestVault, O=Acme, OU=Crypto");

        Assert.True(CertificateValidator.HasVaultSubjectPattern(cert));
    }

    /// <summary>
    /// Verifies that the subject check is case-insensitive per the Vault convention.
    /// </summary>
    [Fact]
    public void HasVaultSubjectPattern_CaseInsensitive_ReturnsTrue()
    {
        using var cert = CreateCert("CN=vault: TestVault, O=Acme, OU=Crypto");

        Assert.True(CertificateValidator.HasVaultSubjectPattern(cert));
    }

    /// <summary>
    /// Verifies that a certificate without the "CN=Vault:" prefix is rejected.
    /// </summary>
    [Fact]
    public void HasVaultSubjectPattern_WithNonVaultSubject_ReturnsFalse()
    {
        using var cert = CreateCert("CN=RegularCertificate");

        Assert.False(CertificateValidator.HasVaultSubjectPattern(cert));
    }

    /// <summary>
    /// Verifies that a null certificate throws <see cref="ArgumentNullException"/>.
    /// </summary>
    [Fact]
    public void HasVaultSubjectPattern_NullCertificate_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() =>
            CertificateValidator.HasVaultSubjectPattern(null!));
    }

    // ─── HasVaultOid ─────────────────────────────────────────────────────

    /// <summary>
    /// Verifies that a certificate with the Vault EKU OID returns true.
    /// </summary>
    [Fact]
    public void HasVaultOid_WithVaultEku_ReturnsTrue()
    {
        using var cert = CreateFullVaultCert();

        Assert.True(CertificateValidator.HasVaultOid(cert, VaultOid));
    }

    /// <summary>
    /// Verifies that a certificate without any EKU extension returns false.
    /// </summary>
    [Fact]
    public void HasVaultOid_WithoutEkuExtension_ReturnsFalse()
    {
        using var cert = CreateCert("CN=Vault: NoOid");

        Assert.False(CertificateValidator.HasVaultOid(cert, VaultOid));
    }

    /// <summary>
    /// Verifies that a certificate with an EKU but a different OID returns false.
    /// </summary>
    [Fact]
    public void HasVaultOid_WithDifferentOid_ReturnsFalse()
    {
        using var cert = CreateCertWithEku("CN=Vault: WrongOid", "1.2.3.4.5");

        Assert.False(CertificateValidator.HasVaultOid(cert, VaultOid));
    }

    /// <summary>
    /// Verifies null guards on HasVaultOid.
    /// </summary>
    [Fact]
    public void HasVaultOid_NullCertificate_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() =>
            CertificateValidator.HasVaultOid(null!, VaultOid));
    }

    /// <summary>
    /// Verifies null guards on HasVaultOid vaultOid parameter.
    /// </summary>
    [Fact]
    public void HasVaultOid_NullOid_ThrowsArgumentNullException()
    {
        using var cert = CreateCert("CN=Test");

        Assert.Throws<ArgumentNullException>(() =>
            CertificateValidator.HasVaultOid(cert, null!));
    }

    // ─── HasEncryptionKeyUsage ────────────────────────────────────────────

    /// <summary>
    /// Verifies that a certificate with KeyEncipherment key usage passes.
    /// </summary>
    [Fact]
    public void HasEncryptionKeyUsage_WithKeyEncipherment_ReturnsTrue()
    {
        using var cert = CreateCertWithKeyUsage(
            "CN=Vault: EncTest",
            X509KeyUsageFlags.KeyEncipherment);

        Assert.True(CertificateValidator.HasEncryptionKeyUsage(cert));
    }

    /// <summary>
    /// Verifies that a certificate with DataEncipherment key usage passes.
    /// </summary>
    [Fact]
    public void HasEncryptionKeyUsage_WithDataEncipherment_ReturnsTrue()
    {
        using var cert = CreateCertWithKeyUsage(
            "CN=Vault: EncTest",
            X509KeyUsageFlags.DataEncipherment);

        Assert.True(CertificateValidator.HasEncryptionKeyUsage(cert));
    }

    /// <summary>
    /// Verifies that a certificate with only DigitalSignature key usage fails.
    /// </summary>
    [Fact]
    public void HasEncryptionKeyUsage_WithOnlyDigitalSignature_ReturnsFalse()
    {
        using var cert = CreateCertWithKeyUsage(
            "CN=Vault: SigOnly",
            X509KeyUsageFlags.DigitalSignature);

        Assert.False(CertificateValidator.HasEncryptionKeyUsage(cert));
    }

    /// <summary>
    /// Verifies that a certificate without any Key Usage extension passes (extension is optional).
    /// </summary>
    [Fact]
    public void HasEncryptionKeyUsage_WithNoKeyUsageExtension_ReturnsTrue()
    {
        using var cert = CreateCert("CN=Vault: NoKU");

        Assert.True(CertificateValidator.HasEncryptionKeyUsage(cert));
    }

    /// <summary>
    /// Verifies null guards on HasEncryptionKeyUsage.
    /// </summary>
    [Fact]
    public void HasEncryptionKeyUsage_NullCertificate_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() =>
            CertificateValidator.HasEncryptionKeyUsage(null!));
    }

    // ─── Validate — success path ─────────────────────────────────────────

    /// <summary>
    /// Verifies that a fully valid Vault certificate returns a passing result.
    /// </summary>
    [Fact]
    public void Validate_FullyValidCertificate_ReturnsSuccess()
    {
        using var cert = CreateFullVaultCert();

        var result = CertificateValidator.Validate(cert, VaultOid);

        Assert.True(result.IsValid);
        Assert.Null(result.FailureReason);
        Assert.True(result.KeySizeBits >= 2048);
    }

    // ─── Validate — each failure reason ──────────────────────────────────

    /// <summary>
    /// Verifies that an expired certificate fails with <see cref="CertificateValidationFailure.NotWithinValidityPeriod"/>.
    /// </summary>
    [Fact]
    public void Validate_ExpiredCertificate_ReturnsNotWithinValidityPeriod()
    {
        using var cert = CreateExpiredVaultCert();

        var result = CertificateValidator.Validate(cert, VaultOid);

        Assert.False(result.IsValid);
        Assert.Equal(CertificateValidationFailure.NotWithinValidityPeriod, result.FailureReason);
    }

    /// <summary>
    /// Verifies that a currently-valid certificate fails when the injected clock is set to a
    /// time after the certificate's NotAfter date, without needing a real expired certificate.
    /// Demonstrates the CRYPTO-003 clock-injection testability seam.
    /// </summary>
    [Fact]
    public void Validate_WithClockSetAfterExpiry_ReturnsNotWithinValidityPeriod()
    {
        using var cert = CreateFullVaultCert();
        Func<DateTime> futureClock = () => DateTime.UtcNow.AddYears(10);

        var result = CertificateValidator.Validate(cert, VaultOid, futureClock);

        Assert.False(result.IsValid);
        Assert.Equal(CertificateValidationFailure.NotWithinValidityPeriod, result.FailureReason);
    }

    /// <summary>
    /// Verifies that a certificate whose real dates are expired passes the validity-period
    /// check when the injected clock is set to a time within the certificate's valid window.
    /// Demonstrates the CRYPTO-003 clock-injection testability seam.
    /// </summary>
    [Fact]
    public void Validate_WithClockSetToValidPeriod_ExpiredCertPassesValidityCheck()
    {
        // Cert is valid from 60 days ago to 30 days ago (see CreateExpiredVaultCert).
        using var cert = CreateExpiredVaultCert();
        Func<DateTime> clockDuringValidPeriod = () => DateTime.UtcNow.AddDays(-45);

        var result = CertificateValidator.Validate(cert, VaultOid, clockDuringValidPeriod);

        // Validity period passes; remaining checks fail for other reasons (private key, etc.)
        // — the important assertion is that NotWithinValidityPeriod is NOT the failure reason.
        Assert.NotEqual(CertificateValidationFailure.NotWithinValidityPeriod, result.FailureReason);
    }

    /// <summary>
    /// Verifies that a certificate with a non-Vault subject fails with <see cref="CertificateValidationFailure.SubjectPatternMismatch"/>.
    /// </summary>
    [Fact]
    public void Validate_NonVaultSubject_ReturnsSubjectPatternMismatch()
    {
        using var cert = CreateFullVaultCert(subject: "CN=RegularCertificate");

        var result = CertificateValidator.Validate(cert, VaultOid);

        Assert.False(result.IsValid);
        Assert.Equal(CertificateValidationFailure.SubjectPatternMismatch, result.FailureReason);
    }

    /// <summary>
    /// Verifies that a certificate with a small RSA key fails with <see cref="CertificateValidationFailure.KeySizeBelowMinimum"/>.
    /// </summary>
    [Fact]
    public void Validate_WeakKeySize_ReturnsKeySizeBelowMinimum()
    {
        using var cert = CreateFullVaultCert(keySizeBits: 1024);

        var result = CertificateValidator.Validate(cert, VaultOid);

        Assert.False(result.IsValid);
        Assert.Equal(CertificateValidationFailure.KeySizeBelowMinimum, result.FailureReason);
        Assert.Equal(1024, result.KeySizeBits);
    }

    /// <summary>
    /// Verifies that a certificate with wrong key usage fails with <see cref="CertificateValidationFailure.KeyUsageNotPermitted"/>.
    /// </summary>
    [Fact]
    public void Validate_WrongKeyUsage_ReturnsKeyUsageNotPermitted()
    {
        using var cert = CreateFullVaultCert(keyUsage: X509KeyUsageFlags.DigitalSignature);

        var result = CertificateValidator.Validate(cert, VaultOid);

        Assert.False(result.IsValid);
        Assert.Equal(CertificateValidationFailure.KeyUsageNotPermitted, result.FailureReason);
    }

    /// <summary>
    /// Verifies that a certificate without the Vault OID fails with <see cref="CertificateValidationFailure.MissingVaultOid"/>.
    /// </summary>
    [Fact]
    public void Validate_MissingVaultOid_ReturnsMissingVaultOid()
    {
        using var cert = CreateFullVaultCert(includeVaultOid: false);

        var result = CertificateValidator.Validate(cert, VaultOid);

        Assert.False(result.IsValid);
        Assert.Equal(CertificateValidationFailure.MissingVaultOid, result.FailureReason);
    }

    /// <summary>
    /// Verifies that a certificate without a private key fails with <see cref="CertificateValidationFailure.MissingPrivateKey"/>.
    /// </summary>
    [Fact]
    public void Validate_NoPrivateKey_ReturnsMissingPrivateKey()
    {
        using var cert = CreateFullVaultCert(includePrivateKey: false);

        var result = CertificateValidator.Validate(cert, VaultOid);

        Assert.False(result.IsValid);
        Assert.Equal(CertificateValidationFailure.MissingPrivateKey, result.FailureReason);
    }

    /// <summary>
    /// Verifies that Validate never throws on validation failure — it returns a result object.
    /// </summary>
    [Fact]
    public void Validate_Failure_DoesNotThrow()
    {
        using var cert = CreateCert("CN=BadCert");

        var exception = Record.Exception(() => CertificateValidator.Validate(cert, VaultOid));

        Assert.Null(exception);
    }

    /// <summary>
    /// Verifies null guards on Validate.
    /// </summary>
    [Fact]
    public void Validate_NullCertificate_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() =>
            CertificateValidator.Validate(null!, VaultOid));
    }

    /// <summary>
    /// Verifies null guards on Validate vaultOid parameter.
    /// </summary>
    [Fact]
    public void Validate_NullOid_ThrowsArgumentNullException()
    {
        using var cert = CreateCert("CN=Test");

        Assert.Throws<ArgumentNullException>(() =>
            CertificateValidator.Validate(cert, null!));
    }

    // ─── Validate — KeySizeBits is populated on success ──────────────────

    /// <summary>
    /// Verifies that the key size is captured in the result on success.
    /// </summary>
    [Fact]
    public void Validate_Success_CapturesKeySizeInBits()
    {
        using var cert = CreateFullVaultCert(keySizeBits: 4096);

        var result = CertificateValidator.Validate(cert, VaultOid);

        Assert.True(result.IsValid);
        Assert.Equal(4096, result.KeySizeBits);
    }

    // ─── CertificateValidationResult ─────────────────────────────────────

    /// <summary>
    /// Verifies that a success result has IsValid = true and null FailureReason.
    /// </summary>
    [Fact]
    public void CertificateValidationResult_Success_PropertiesAreCorrect()
    {
        var result = CertificateValidationResult.Success(2048);

        Assert.True(result.IsValid);
        Assert.Null(result.FailureReason);
        Assert.Equal(2048, result.KeySizeBits);
    }

    /// <summary>
    /// Verifies that a failure result has IsValid = false and the correct FailureReason.
    /// </summary>
    [Fact]
    public void CertificateValidationResult_Failure_PropertiesAreCorrect()
    {
        var result = CertificateValidationResult.Failure(
            CertificateValidationFailure.MissingRsaPublicKey);

        Assert.False(result.IsValid);
        Assert.Equal(CertificateValidationFailure.MissingRsaPublicKey, result.FailureReason);
        Assert.Equal(0, result.KeySizeBits);
    }

    /// <summary>
    /// Verifies that a failure result preserves the key size when provided.
    /// </summary>
    [Fact]
    public void CertificateValidationResult_FailureWithKeySize_PreservesKeySize()
    {
        var result = CertificateValidationResult.Failure(
            CertificateValidationFailure.KeySizeBelowMinimum, 1024);

        Assert.False(result.IsValid);
        Assert.Equal(1024, result.KeySizeBits);
    }

    // ─── Certificate factory helpers ─────────────────────────────────────

    /// <summary>
    /// Creates a minimal self-signed certificate with the specified subject.
    /// No EKU, no Key Usage extension.
    /// </summary>
    private static X509Certificate2 CreateCert(string subject, int keySizeBits = 2048)
    {
        using var rsa = RSA.Create(keySizeBits);
        var request = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(365));

        // Re-import with private key
        return X509CertificateLoader.LoadPkcs12(
            cert.Export(X509ContentType.Pfx, string.Empty),
            string.Empty,
            X509KeyStorageFlags.Exportable);
    }

    /// <summary>
    /// Creates a certificate with a specific EKU OID.
    /// </summary>
    private static X509Certificate2 CreateCertWithEku(string subject, string ekuOid)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        var eku = new OidCollection { new Oid(ekuOid) };
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(eku, critical: false));

        var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(365));
        return X509CertificateLoader.LoadPkcs12(
            cert.Export(X509ContentType.Pfx, string.Empty),
            string.Empty,
            X509KeyStorageFlags.Exportable);
    }

    /// <summary>
    /// Creates a certificate with a specific Key Usage extension.
    /// </summary>
    private static X509Certificate2 CreateCertWithKeyUsage(string subject, X509KeyUsageFlags keyUsage)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(keyUsage, critical: true));

        var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(365));
        return X509CertificateLoader.LoadPkcs12(
            cert.Export(X509ContentType.Pfx, string.Empty),
            string.Empty,
            X509KeyStorageFlags.Exportable);
    }

    /// <summary>
    /// Creates a fully valid Vault certificate with all required attributes.
    /// Parameters allow selectively omitting attributes to test individual failure paths.
    /// </summary>
    private static X509Certificate2 CreateFullVaultCert(
        string subject = "CN=Vault: TestVault, O=Acme, OU=Crypto",
        int keySizeBits = 2048,
        X509KeyUsageFlags keyUsage = X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment,
        bool includeVaultOid = true,
        bool includePrivateKey = true)
    {
        using var rsa = RSA.Create(keySizeBits);
        var request = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        // Key Usage extension
        request.CertificateExtensions.Add(new X509KeyUsageExtension(keyUsage, critical: true));

        // EKU with Vault OID
        if (includeVaultOid)
        {
            var eku = new OidCollection { new Oid(VaultOid, VaultOidFriendlyName) };
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(eku, critical: false));
        }

        var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(365));

        if (!includePrivateKey)
        {
            // Export public cert only (DER) — no private key
            var publicCertBytes = cert.Export(X509ContentType.Cert);
            cert.Dispose();
            return X509CertificateLoader.LoadCertificate(publicCertBytes);
        }

        // Re-import with private key
        var pfx = cert.Export(X509ContentType.Pfx, string.Empty);
        cert.Dispose();
        return X509CertificateLoader.LoadPkcs12(pfx, string.Empty, X509KeyStorageFlags.Exportable);
    }

    /// <summary>
    /// Creates a fully valid Vault certificate that is expired.
    /// </summary>
    private static X509Certificate2 CreateExpiredVaultCert()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=Vault: Expired, O=Acme, OU=Crypto",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment,
                critical: true));

        var eku = new OidCollection { new Oid(VaultOid, VaultOidFriendlyName) };
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(eku, critical: false));

        var cert = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-60),
            DateTimeOffset.UtcNow.AddDays(-30));

        var pfx = cert.Export(X509ContentType.Pfx, string.Empty);
        cert.Dispose();
        return X509CertificateLoader.LoadPkcs12(pfx, string.Empty, X509KeyStorageFlags.Exportable);
    }
}
