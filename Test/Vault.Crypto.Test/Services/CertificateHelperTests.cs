// <copyright file="CertificateHelperTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Microsoft.Extensions.Logging;
using Vault.Crypto.Services;
using Xunit;

namespace Vault.Crypto.Test.Tests;

/// <summary>
/// Tests for the <see cref="CertificateHelper"/> class to verify thumbprint normalization and certificate operations.
/// </summary>
public class CertificateHelperTests
{
    /// <summary>
    /// Valid SHA-1 thumbprint for testing (40 hex characters).
    /// </summary>
    private const string ValidThumbprint = "1234567890ABCDEF1234567890ABCDEF12345678";

    /// <summary>
    /// Tests that valid thumbprint formats are correctly normalized.
    /// </summary>
    /// <param name="input">The input thumbprint to normalize.</param>
    /// <param name="expected">The expected normalized thumbprint.</param>
    [Theory]
    [InlineData("1234567890ABCDEF1234567890ABCDEF12345678", "1234567890ABCDEF1234567890ABCDEF12345678")] // Already normalized
    [InlineData("1234567890abcdef1234567890abcdef12345678", "1234567890ABCDEF1234567890ABCDEF12345678")] // Lowercase to uppercase
    [InlineData("12 34 56 78 90 AB CD EF 12 34 56 78 90 AB CD EF 12 34 56 78", "1234567890ABCDEF1234567890ABCDEF12345678")] // Spaces removed
    [InlineData("12345678 90ABCDEF 12345678 90ABCDEF 12345678", "1234567890ABCDEF1234567890ABCDEF12345678")] // Mixed spacing
    [InlineData("aabbccdd11223344aabbccdd11223344aabbccdd", "AABBCCDD11223344AABBCCDD11223344AABBCCDD")] // All lowercase
    public void NormalizeThumbprint_WithValidFormat_ReturnsNormalizedThumbprint(string input, string expected)
    {
        // Act
        var result = CertificateHelper.NormalizeThumbprint(input);

        // Assert
        Assert.Equal(expected, result);
    }

    /// <summary>
    /// VCS-028: Tests that NormalizeThumbprint strips all Unicode whitespace categories,
    /// not just ASCII space. Embedding U+00A0 or U+200B must not allow a smuggled
    /// non-hex thumbprint to pass validation.
    /// </summary>
    /// <param name="unicodeWhitespace">A thumbprint containing Unicode whitespace.</param>
    [Theory]
    [InlineData("1234567890ABCDEF1234567890ABCDEF12345678\u00A0")] // trailing non-breaking space
    [InlineData("\u00A01234567890ABCDEF1234567890ABCDEF12345678")] // leading non-breaking space
    [InlineData("1234567890ABCDEF\u00A01234567890ABCDEF12345678")] // mid non-breaking space (40 after strip)
    [InlineData("1234567890ABCDEF1234567890ABCDEF12345678\u200B")] // trailing zero-width space
    [InlineData("1234567890ABCDEF\u200B1234567890ABCDEF12345678")] // mid zero-width space (40 after strip)
    [InlineData("1234567890ABCDEF1234567890ABCDEF12345678\u2003")] // trailing em space
    [InlineData("1234567890ABCDEF\u3000\u3000\u3000\u3000\u3000\u3000\u3000\u3000\u3000\u3000\u3000\u30001234567890ABCDEF12345678")] // ideographic spaces stripped → 40 chars
    public void NormalizeThumbprint_WithUnicodeWhitespace_StripsAndNormalizes(string unicodeWhitespace)
    {
        // All inputs collapse to exactly 40 valid hex chars after stripping — must succeed.
        var result = CertificateHelper.NormalizeThumbprint(unicodeWhitespace);
        Assert.Equal(40, result.Length);
        Assert.Matches("^[0-9A-F]{40}$", result);
    }

    /// <summary>
    /// VCS-028: A smuggled thumbprint where Unicode whitespace pads a short hex sequence to
    /// appear 40 chars before stripping but is only 39 valid hex chars after — must be rejected.
    /// </summary>
    [Fact]
    public void NormalizeThumbprint_WithUnicodeWhitespacePaddingShortHex_ThrowsArgumentException()
    {
        // 39 hex chars + 1 non-breaking space = 40 visible chars before stripping → 39 after
        var smuggled = "1234567890ABCDEF1234567890ABCDEF1234567\u00A0";

        var ex = Assert.Throws<ArgumentException>(() =>
            CertificateHelper.NormalizeThumbprint(smuggled));

        Assert.Contains("SHA-1", ex.Message);
    }

    /// <summary>
    /// Tests that thumbprints with invalid length throw ArgumentException (Issue #4).
    /// </summary>
    /// <param name="invalidThumbprint">The invalid thumbprint to test.</param>
    [Theory]
    [InlineData("")] // Empty (handled by Guard)
    [InlineData("123")] // Too short
    [InlineData("1234567890ABCDEF12345678")] // 24 chars (too short)
    [InlineData("1234567890ABCDEF1234567890ABCDEF1234567")] // 39 chars (one short)
    [InlineData("1234567890ABCDEF1234567890ABCDEF123456789")] // 41 chars (one too long)
    [InlineData("1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF")] // 50 chars (too long)
    public void NormalizeThumbprint_WithInvalidLength_ThrowsArgumentException(string invalidThumbprint)
    {
        // Act & Assert
        var ex = Assert.Throws<ArgumentException>(() =>
            CertificateHelper.NormalizeThumbprint(invalidThumbprint));

        // VCS-083: Unified error message — does not reveal whether length or hex check failed
        if (!string.IsNullOrWhiteSpace(invalidThumbprint))
        {
            Assert.Contains("SHA-1", ex.Message);
        }
    }

    /// <summary>
    /// Tests that thumbprints with invalid characters throw ArgumentException (Issue #4).
    /// </summary>
    /// <param name="invalidThumbprint">The invalid thumbprint to test.</param>
    [Theory]
    [InlineData("1234567890ABCDEF1234567890ABCDEF1234567G")] // 'G' is not hex
    [InlineData("1234567890ABCDEF1234567890ABCDEF1234567X")] // 'X' is not hex
    [InlineData("1234567890ABCDEF-1234567890ABCDEF12345678")] // Hyphen
    [InlineData("1234567890ABCDEF:1234567890ABCDEF12345678")] // Colon
    [InlineData("1234567890ABCDEF/1234567890ABCDEF12345678")] // Slash
    [InlineData("1234567890ABCDEF!1234567890ABCDEF12345678")] // Exclamation
    [InlineData("1234567890ABCDEF 1234567890ABCDEF1234567")] // Space in middle (39 chars after removal)
    public void NormalizeThumbprint_WithInvalidCharacters_ThrowsArgumentException(string invalidThumbprint)
    {
        // Act & Assert
        var ex = Assert.Throws<ArgumentException>(() =>
            CertificateHelper.NormalizeThumbprint(invalidThumbprint));

        // VCS-083: Unified error message — same generic message for both failure modes
        Assert.Contains("SHA-1", ex.Message);
    }

    /// <summary>
    /// Tests that null or whitespace thumbprints throw ArgumentException.
    /// </summary>
    /// <param name="invalidThumbprint">The invalid thumbprint to test.</param>
    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("\t")]
    [InlineData("\n")]
    public void NormalizeThumbprint_WithEmptyOrWhitespace_ThrowsArgumentException(string invalidThumbprint)
    {
        // Act & Assert
        Assert.ThrowsAny<ArgumentException>(() =>
            CertificateHelper.NormalizeThumbprint(invalidThumbprint));
    }

    /// <summary>
    /// Tests that null thumbprint throws ArgumentNullException.
    /// </summary>
    [Fact]
    public void NormalizeThumbprint_WithNull_ThrowsArgumentNullException()
    {
        // Act & Assert
        Assert.Throws<ArgumentNullException>(() =>
            CertificateHelper.NormalizeThumbprint(null!));
    }

    /// <summary>
    /// Tests that ExtractCertificateBindingId returns null for legacy certificates without the extension.
    /// </summary>
    [Fact]
    public void ExtractCertificateBindingId_WithoutExtension_ReturnsNull()
    {
        // Arrange - Create a certificate without the binding ID extension
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            new X500DistinguishedName("CN=Test Legacy Certificate"),
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        using var cert = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1));

        // Act
        var bindingId = CertificateHelper.ExtractCertificateBindingId(cert);

        // Assert
        Assert.Null(bindingId);
    }

    /// <summary>
    /// Tests that ExtractCertificateBindingId returns null for certificates with malformed extension (wrong length).
    /// Issue #7: Validates diagnostic logging for troubleshooting.
    /// </summary>
    /// <param name="lengthBytes">The length of the malformed extension data in bytes.</param>
    [Theory]
    [InlineData(8)] // Too short
    [InlineData(15)] // One byte short
    [InlineData(17)] // One byte too long
    [InlineData(32)] // Way too long
    [InlineData(0)] // Empty
    public void ExtractCertificateBindingId_WithInvalidLength_ReturnsNull(int lengthBytes)
    {
        // Arrange - Create a certificate with malformed binding ID extension
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            new X500DistinguishedName("CN=Test Malformed Certificate"),
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        // Add malformed Certificate Binding ID extension with wrong length
        var malformedData = new byte[lengthBytes];
        for (int i = 0; i < lengthBytes; i++)
        {
            malformedData[i] = (byte)(i % 256);
        }

        var extension = new X509Extension(
            new Oid(CertificateHelper.CertificateBindingIdOid, "Certificate Binding ID"),
            malformedData,
            critical: false);

        request.CertificateExtensions.Add(extension);

        using var cert = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1));

        // Act
        var bindingId = CertificateHelper.ExtractCertificateBindingId(cert);

        // Assert - Should return null for invalid length
        Assert.Null(bindingId);
    }

    /// <summary>
    /// Tests that ExtractCertificateBindingId successfully extracts valid GUID from certificate.
    /// </summary>
    [Fact]
    public void ExtractCertificateBindingId_WithValidExtension_ReturnsGuid()
    {
        // Arrange - Create a certificate with valid binding ID extension
        var expectedBindingId = Guid.NewGuid();

        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            new X500DistinguishedName("CN=Test Valid Certificate"),
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        // Add valid Certificate Binding ID extension
        var guidBytes = expectedBindingId.ToByteArray();
        var extension = new X509Extension(
            new Oid(CertificateHelper.CertificateBindingIdOid, "Certificate Binding ID"),
            guidBytes,
            critical: false);

        request.CertificateExtensions.Add(extension);

        using var cert = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1));

        // Act
        var actualBindingId = CertificateHelper.ExtractCertificateBindingId(cert);

        // Assert
        Assert.NotNull(actualBindingId);
        Assert.Equal(expectedBindingId, actualBindingId.Value);
    }

    /// <summary>
    /// VCS-029: Tests that ExtractCertificateBindingId emits a LogWarning via the supplied
    /// ILogger when the binding-ID extension has an invalid length, so the event is visible
    /// in release builds and not silently swallowed.
    /// </summary>
    [Fact]
    public void ExtractCertificateBindingId_WithInvalidLength_LogsWarning()
    {
        // Arrange
        var logger = new RecordingLogger();

        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            new X500DistinguishedName("CN=Test Malformed Certificate"),
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        var malformedData = new byte[8]; // Wrong length — must be 16
        var extension = new X509Extension(
            new Oid(CertificateHelper.CertificateBindingIdOid, "Certificate Binding ID"),
            malformedData,
            critical: false);

        request.CertificateExtensions.Add(extension);

        using var cert = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1));

        // Act
        var result = CertificateHelper.ExtractCertificateBindingId(cert, logger);

        // Assert — returns null AND emits a Warning-level log entry
        Assert.Null(result);
        Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Warning, logger.Entries[0].Level);
    }

    /// <summary>
    /// VCS-029: Tests that ExtractCertificateBindingId still returns null and does not throw
    /// when no logger is supplied (null logger path), preserving the existing no-log behaviour
    /// for callers that opt out of logging.
    /// </summary>
    [Fact]
    public void ExtractCertificateBindingId_WithInvalidLength_NoLogger_ReturnsNullWithoutThrowing()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            new X500DistinguishedName("CN=Test Malformed Certificate"),
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        var malformedData = new byte[8];
        var extension = new X509Extension(
            new Oid(CertificateHelper.CertificateBindingIdOid, "Certificate Binding ID"),
            malformedData,
            critical: false);

        request.CertificateExtensions.Add(extension);

        using var cert = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1));

        // logger = null (default) — must not throw
        var result = CertificateHelper.ExtractCertificateBindingId(cert);

        Assert.Null(result);
    }

    /// <summary>
    /// VCS-083: Verifies that wrong-length and invalid-hex thumbprints produce identical
    /// error messages, eliminating the timing-oracle distinction between failure modes.
    /// </summary>
    [Fact]
    public void NormalizeThumbprint_WrongLengthAndInvalidHex_ProduceSameErrorMessage()
    {
        // Wrong length (39 chars, all valid hex)
        var wrongLength = "1234567890ABCDEF1234567890ABCDEF1234567";

        // Correct length (40 chars) but contains non-hex character 'Z'
        var invalidHex = "1234567890ABCDEF1234567890ABCDEF1234567Z";

        var exLength = Assert.Throws<ArgumentException>(() =>
            CertificateHelper.NormalizeThumbprint(wrongLength));

        var exHex = Assert.Throws<ArgumentException>(() =>
            CertificateHelper.NormalizeThumbprint(invalidHex));

        // Both must produce the exact same error message — no distinguishing oracle
        Assert.Equal(exLength.Message, exHex.Message);
    }

    /// <summary>
    /// VCS-083: Verifies that the error message does not leak the input length,
    /// expected length, or which validation step failed.
    /// </summary>
    [Theory]
    [InlineData("123")] // Too short
    [InlineData("1234567890ABCDEF1234567890ABCDEF1234567Z")] // Invalid hex at end
    [InlineData("G234567890ABCDEF1234567890ABCDEF12345678")] // Invalid hex at start
    [InlineData("1234567890ABCDEF1234567890ABCDEF123456789")] // 41 chars
    public void NormalizeThumbprint_ErrorMessage_DoesNotLeakValidationDetails(string badThumbprint)
    {
        var ex = Assert.Throws<ArgumentException>(() =>
            CertificateHelper.NormalizeThumbprint(badThumbprint));

        // Must not reveal which check failed or input characteristics
        Assert.DoesNotContain("length", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("character", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(badThumbprint.Length.ToString(), ex.Message);
    }

    /// <summary>
    /// Minimal ILogger implementation that records log entries for assertion in tests.
    /// Avoids any external mocking dependency.
    /// </summary>
    private sealed class RecordingLogger : ILogger
    {
        public List<(LogLevel Level, string Message)> Entries { get; } = new();

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            Entries.Add((logLevel, formatter(state, exception)));
        }
    }
}
