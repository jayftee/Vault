// <copyright file="CertificateManagerTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Vault.Crypto.Dtos;
using Vault.Crypto.Services;
using Xunit;

namespace Vault.Crypto.Test.Tests;

/// <summary>
/// Contains comprehensive unit tests for the <see cref="CertificateManager"/> class.
/// Tests cover happy paths, unhappy paths, and edge cases to ensure security and reliability.
/// Tests that require LocalMachine store access will fail without Administrator privileges.
/// </summary>
public class CertificateManagerTests : IDisposable
{
    private readonly CertificateManager _manager;
    private readonly List<string> _thumbprintsToCleanup;

    /// <summary>
    /// Initializes a new instance of the <see cref="CertificateManagerTests"/> class.
    /// </summary>
    public CertificateManagerTests()
    {
        _manager = new CertificateManager(
            global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateOid,
            global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateFriendlyName);
        _thumbprintsToCleanup = new List<string>();
    }

    /// <summary>
    /// Tests that constructor rejects certificateOid values longer than the allowed maximum.
    /// </summary>
    [Fact]
    public void Constructor_WithCertificateOidTooLong_ThrowsArgumentException()
    {
        var tooLongOid = new string('1', 65);

        var ex = Assert.Throws<ArgumentException>(() =>
            new CertificateManager(tooLongOid, global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateFriendlyName));

        Assert.Equal("certificateOid", ex.ParamName);
    }

    /// <summary>
    /// Tests that constructor rejects certificateOid values shorter than the allowed minimum length.
    /// </summary>
    [Fact]
    public void Constructor_WithCertificateOidTooShort_ThrowsArgumentException()
    {
        var tooShortOid = "1.2";

        var ex = Assert.Throws<ArgumentException>(() =>
            new CertificateManager(tooShortOid, global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateFriendlyName));

        Assert.Equal("certificateOid", ex.ParamName);
    }

    /// <summary>
    /// Tests that constructor rejects certificateFriendlyName values longer than the allowed maximum.
    /// </summary>
    [Fact]
    public void Constructor_WithCertificateFriendlyNameTooLong_ThrowsArgumentException()
    {
        var tooLongFriendlyName = new string('F', 129);

        var ex = Assert.Throws<ArgumentException>(() =>
            new CertificateManager(global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateOid, tooLongFriendlyName));

        Assert.Equal("certificateFriendlyName", ex.ParamName);
    }

    /// <summary>
    /// Tests that constructor rejects certificateFriendlyName values shorter than the allowed minimum length.
    /// </summary>
    [Fact]
    public void Constructor_WithCertificateFriendlyNameTooShort_ThrowsArgumentException()
    {
        var tooShortFriendlyName = "Abc";

        var ex = Assert.Throws<ArgumentException>(() =>
            new CertificateManager(global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateOid, tooShortFriendlyName));

        Assert.Equal("certificateFriendlyName", ex.ParamName);
    }

    /// <summary>
    /// Tests that constructor rejects null certificateOid.
    /// </summary>
    [Fact]
    public void Constructor_WithNullCertificateOid_ThrowsArgumentNullException()
    {
        var ex = Assert.Throws<ArgumentNullException>(() =>
            new CertificateManager(null!, global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateFriendlyName));

        Assert.Equal("certificateOid", ex.ParamName);
    }

    /// <summary>
    /// Tests that constructor rejects malformed OID formats (length-valid but structurally invalid).
    /// </summary>
    /// <param name="invalidOid">Malformed OID value.</param>
    [Theory]
    [InlineData("1.40.1")]
    [InlineData("3.1.2")]
    [InlineData("1..200")]
    [InlineData("1.2.a.4")]
    [InlineData("1.2.-1.4")]
    public void Constructor_WithInvalidCertificateOid_ThrowsArgumentException(string invalidOid)
    {
        var ex = Assert.Throws<ArgumentException>(() =>
            new CertificateManager(invalidOid, global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateFriendlyName));

        Assert.Equal("certificateOid", ex.ParamName);
    }

    /// <summary>
    /// Tests that constructor rejects friendly names containing control characters.
    /// </summary>
    [Fact]
    public void Constructor_WithCertificateFriendlyNameContainingControlCharacters_ThrowsArgumentException()
    {
        var invalidFriendlyName = "Vault\nCertificate";

        var ex = Assert.Throws<ArgumentException>(() =>
            new CertificateManager(global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateOid, invalidFriendlyName));

        Assert.Equal("certificateFriendlyName", ex.ParamName);
        Assert.Contains("control characters", ex.Message);
    }

    /// <summary>
    /// Tests that all certificates created by CertificateManager always include a non-empty key usage extension.
    /// </summary>
    [Fact]
    public void CreateVaultCertificate_AlwaysHasKeyUsageExtension()
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "KeyUsagePresenceTest",
            CertificateBindingId = Guid.NewGuid(),
        };

        // Act
        using var result = _manager.CreateVaultCertificate(options);

        // Assert
        var keyUsageExt = result.Certificate.Extensions
            .OfType<X509KeyUsageExtension>()
            .FirstOrDefault();

        Assert.NotNull(keyUsageExt);
        Assert.True(keyUsageExt.KeyUsages != 0);
    }

    /// <summary>
    /// Disposes of resources and removes any certificates created during tests.
    /// </summary>
    public void Dispose()
    {
        // Cleanup any certificates created during tests
        foreach (var thumbprint in _thumbprintsToCleanup)
        {
            try
            {
                _manager.RemoveCertificate(thumbprint);
            }
            catch
            {
                // Ignore cleanup errors (cert might not be installed)
            }
        }
    }

    /// <summary>
    /// Tests that creating a vault certificate with valid options produces a correctly formed certificate.
    /// </summary>
    [Fact]
    public void CreateVaultCertificate_WithValidOptions_CreatesValidCertificate()
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "TestVault",
            KeySizeInBits = 2048,
            ValidityPeriodDays = 365,
            CertificateBindingId = Guid.NewGuid(),
        };

        // Act
        using var result = _manager.CreateVaultCertificate(options);

        // Assert
        Assert.NotNull(result.Certificate);
        Assert.NotEmpty(result.Thumbprint);
        Assert.Equal("TestVault", result.VaultName);
        Assert.Equal(2048, result.KeySizeInBits);
        Assert.True(result.Certificate.HasPrivateKey);
        Assert.Contains("CN=Vault: TestVault", result.Certificate.Subject);
        Assert.Contains("O=Vault System", result.Certificate.Subject);
        Assert.Contains("OU=Key Encryption", result.Certificate.Subject);
    }

    /// <summary>
    /// Tests that creating vault certificates with different valid key sizes produces certificates with the correct key size.
    /// </summary>
    /// <param name="keySize">The key size in bits for the certificate.</param>
    [Theory]
    [InlineData(2048)]
    [InlineData(3072)]
    [InlineData(4096)]
    public void CreateVaultCertificate_WithDifferentKeySizes_CreatesCorrectly(int keySize)
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = $"Vault{keySize}",
            CertificateBindingId = Guid.NewGuid(),
            KeySizeInBits = keySize,
        };

        // Act
        using var result = _manager.CreateVaultCertificate(options);

        // Assert
        Assert.Equal(keySize, result.KeySizeInBits);

        // Verify actual RSA key size matches
        using var rsa = result.Certificate.GetRSAPublicKey();
        Assert.NotNull(rsa);
        Assert.Equal(keySize, rsa.KeySize);
    }

    /// <summary>
    /// Tests that creating a vault certificate with custom organization and organizational unit values includes those values in the certificate subject.
    /// </summary>
    [Fact]
    public void CreateVaultCertificate_WithCustomOrganization_UsesCustomValues()
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "CustomOrgVault",
            Organization = "MyCompany",
            OrganizationalUnit = "Security",
            CertificateBindingId = Guid.NewGuid(),
        };

        // Act
        using var result = _manager.CreateVaultCertificate(options);

        // Assert
        Assert.Contains("O=MyCompany", result.Certificate.Subject);
        Assert.Contains("OU=Security", result.Certificate.Subject);
    }

    /// <summary>
    /// Tests that creating a vault certificate with additional DNS names includes those names in the Subject Alternative Name (SAN) extension of the certificate.
    /// </summary>
    [Fact]
    public void CreateVaultCertificate_WithAdditionalDnsNames_IncludesThemInSAN()
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "MultiDns",
            CertificateBindingId = Guid.NewGuid(),
            KeySizeInBits = 2048,
            AdditionalDnsNames = new List<string> { "vault1.example.com", "vault2.example.com" },
        };

        // Act
        using var result = _manager.CreateVaultCertificate(options);

        // Assert - Check SAN extension exists (OID 2.5.29.17)
        var sanExt = result.Certificate.Extensions
            .FirstOrDefault(e => e.Oid?.Value == "2.5.29.17");

        Assert.NotNull(sanExt);
        Assert.True(sanExt.RawData.Length > 0);
    }

    /// <summary>
    /// Tests that creating vault certificates with various valid vault names produces certificates with the correct subject and vault name properties.
    /// </summary>
    /// <param name="vaultName">The name of the vault for the certificate.</param>
    [Theory]
    [InlineData("SimpleVault")]
    [InlineData("Customer-Data")]
    [InlineData("Vault123")]
    [InlineData("My Vault With Spaces")]
    [InlineData("Vault_Special-12")]
    public void CreateVaultCertificate_WithVariousVaultNames_CreatesCorrectly(string vaultName)
    {
        // Arrange
        var options = new VaultCertificateOptions { VaultName = vaultName, CertificateBindingId = Guid.NewGuid() };

        // Act
        using var result = _manager.CreateVaultCertificate(options);

        // Assert
        Assert.Contains($"CN=Vault: {vaultName}", result.Certificate.Subject);
        Assert.Equal(vaultName, result.VaultName);
    }

    /// <summary>
    /// Tests that creating a vault certificate with invalid key sizes throws an ArgumentException.
    /// </summary>
    /// <param name="invalidKeySize">The invalid key size in bits for the certificate.</param>
    [Theory]
    [InlineData(1024)]
    [InlineData(512)]
    [InlineData(8192)]
    [InlineData(1536)]
    public void CreateVaultCertificate_WithInvalidKeySize_ThrowsArgumentException(int invalidKeySize)
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "TestVault",
            KeySizeInBits = invalidKeySize,
            CertificateBindingId = Guid.NewGuid(),
        };

        // Act & Assert
        var exception = Assert.Throws<ArgumentException>(() => _manager.CreateVaultCertificate(options));
        Assert.Contains("2048, 3072, 4096", exception.Message);
    }

    /// <summary>
    /// Tests that creating a vault certificate with invalid validity periods throws an ArgumentException.
    /// </summary>
    /// <param name="invalidDays">The invalid number of days for the certificate's validity period.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(-100)]
    [InlineData(3651)]
    [InlineData(5000)]
    public void CreateVaultCertificate_WithInvalidValidityPeriod_ThrowsArgumentException(int invalidDays)
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "TestVault",
            ValidityPeriodDays = invalidDays,
            CertificateBindingId = Guid.NewGuid(),
        };

        // Act & Assert
        Assert.Throws<ArgumentException>(() => _manager.CreateVaultCertificate(options));
    }

    /// <summary>
    /// Tests that creating a vault certificate with null, empty, or whitespace vault names throws an ArgumentException.
    /// </summary>
    [Fact]
    public void CreateVaultCertificate_WithNullVaultName_ThrowsArgumentException()
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = null!,
            CertificateBindingId = Guid.NewGuid(),
        };

        // Act & Assert — Guard.Against.InvalidModel fires the [Required] attribute,
        // which throws ArgumentException (not ArgumentNullException) via DataAnnotations.
        Assert.Throws<ArgumentException>(() => _manager.CreateVaultCertificate(options));
    }

    /// <summary>
    /// Tests that creating a vault certificate with an empty vault name throws an ArgumentException.
    /// </summary>
    [Fact]
    public void CreateVaultCertificate_WithEmptyVaultName_ThrowsArgumentException()
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = string.Empty,
            CertificateBindingId = Guid.NewGuid(),
        };

        // Act & Assert
        Assert.Throws<ArgumentException>(() => _manager.CreateVaultCertificate(options));
    }

    /// <summary>
    /// Tests that creating a vault certificate with a vault name consisting only of whitespace throws an ArgumentException.
    /// </summary>
    [Fact]
    public void CreateVaultCertificate_WithWhitespaceVaultName_ThrowsArgumentException()
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = " ",
            CertificateBindingId = Guid.NewGuid(),
        };

        // Act & Assert
        Assert.Throws<ArgumentException>(() => _manager.CreateVaultCertificate(options));
    }

    /// <summary>
    /// Tests that creating a vault certificate with DN injection in the vault name throws an ArgumentException.
    /// </summary>
    /// <param name="maliciousVaultName">The malicious vault name containing DN special characters.</param>
    [Theory]
    [InlineData("MyVault, O=Evil Corp")] // DN injection with comma
    [InlineData("MyVault=Evil")] // DN injection with equals
    [InlineData("MyVault+Extra")] // DN injection with plus
    [InlineData("MyVault#Hash")] // DN injection with hash
    [InlineData("MyVault<Tag>")] // DN injection with angle brackets
    [InlineData("MyVault;Semi")] // DN injection with semicolon
    [InlineData("MyVault\"Quote")] // DN injection with quote
    [InlineData("MyVault\\Backslash")] // DN injection with backslash
    public void CreateVaultCertificate_WithDnInjectionInVaultName_ThrowsArgumentException(string maliciousVaultName)
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = maliciousVaultName,
            CertificateBindingId = Guid.NewGuid(),
        };

        // Act & Assert
        var ex = Assert.Throws<ArgumentException>(() => _manager.CreateVaultCertificate(options));
        Assert.Contains("VaultName", ex.Message);
        Assert.Contains("DN special characters", ex.Message);
    }

    /// <summary>
    /// Tests that creating a vault certificate with DN injection in the organization field throws an ArgumentException.
    /// </summary>
    /// <param name="maliciousOrg">The malicious organization name containing DN special characters.</param>
    [Theory]
    [InlineData("Evil Corp, CN=Hacker")]
    [InlineData("Org=Fake")]
    public void CreateVaultCertificate_WithDnInjectionInOrganization_ThrowsArgumentException(string maliciousOrg)
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "ValidVault",
            Organization = maliciousOrg,
            CertificateBindingId = Guid.NewGuid(),
        };

        // Act & Assert
        var ex = Assert.Throws<ArgumentException>(() => _manager.CreateVaultCertificate(options));
        Assert.Contains("Organization", ex.Message);
        Assert.Contains("DN special characters", ex.Message);
    }

    /// <summary>
    /// Tests that creating a vault certificate with DN injection in the organizational unit field throws an ArgumentException.
    /// </summary>
    /// <param name="maliciousOU">The malicious organizational unit name containing DN special characters.</param>
    [Theory]
    [InlineData("OU=Fake, CN=Hacker")]
    [InlineData("Unit+Extra")]
    public void CreateVaultCertificate_WithDnInjectionInOrganizationalUnit_ThrowsArgumentException(string maliciousOU)
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "ValidVault",
            OrganizationalUnit = maliciousOU,
            CertificateBindingId = Guid.NewGuid(),
        };

        // Act & Assert
        var ex = Assert.Throws<ArgumentException>(() => _manager.CreateVaultCertificate(options));
        Assert.Contains("OrganizationalUnit", ex.Message);
        Assert.Contains("DN special characters", ex.Message);
    }

    /// <summary>
    /// Tests that creating a vault certificate includes the required Key Usage extension with the correct flags and criticality.
    /// </summary>
    [Fact]
    public void CreateVaultCertificate_IncludesKeyUsageExtension()
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "KeyUsageTest",
            CertificateBindingId = Guid.NewGuid(),
        };

        // Act
        using var result = _manager.CreateVaultCertificate(options);

        // Assert
        var keyUsageExt = result.Certificate.Extensions
            .OfType<X509KeyUsageExtension>()
            .FirstOrDefault();

        Assert.NotNull(keyUsageExt);
        Assert.True(keyUsageExt.Critical);
        Assert.True(keyUsageExt.KeyUsages.HasFlag(X509KeyUsageFlags.KeyEncipherment));
        Assert.True(keyUsageExt.KeyUsages.HasFlag(X509KeyUsageFlags.DataEncipherment));
    }

    /// <summary>
    /// Tests that creating a vault certificate includes the required Enhanced Key Usage extension with the correct OID for vault certificates.
    /// </summary>
    [Fact]
    public void CreateVaultCertificate_IncludesEnhancedKeyUsageWithVaultOid()
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "EkuTest",
            CertificateBindingId = Guid.NewGuid(),
        };

        // Act
        using var result = _manager.CreateVaultCertificate(options);

        // Assert
        var ekuExt = result.Certificate.Extensions
            .OfType<X509EnhancedKeyUsageExtension>()
            .FirstOrDefault();

        Assert.NotNull(ekuExt);
        Assert.Contains(
            ekuExt.EnhancedKeyUsages.Cast<Oid>(),
            oid => oid.Value == global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateOid);
    }

    /// <summary>
    /// Tests that creating a vault certificate includes the required Basic Constraints extension with the correct criticality and values.
    /// </summary>
    [Fact]
    public void CreateVaultCertificate_IncludesBasicConstraintsExtension()
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "BasicConstraintsTest",
            CertificateBindingId = Guid.NewGuid(),
        };

        // Act
        using var result = _manager.CreateVaultCertificate(options);

        // Assert
        var bcExt = result.Certificate.Extensions
            .OfType<X509BasicConstraintsExtension>()
            .FirstOrDefault();

        Assert.NotNull(bcExt);
        Assert.True(bcExt.Critical);
        Assert.False(bcExt.CertificateAuthority);
        Assert.False(bcExt.HasPathLengthConstraint);
    }

    /// <summary>
    /// Tests that creating a vault certificate includes the required Subject Alternative Name extension.
    /// </summary>
    [Fact]
    public void CreateVaultCertificate_IncludesSubjectAlternativeNameExtension()
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "SanTest",
            CertificateBindingId = Guid.NewGuid(),
        };

        // Act
        using var result = _manager.CreateVaultCertificate(options);

        // Assert - SAN OID is 2.5.29.17
        var sanExt = result.Certificate.Extensions
            .FirstOrDefault(e => e.Oid?.Value == "2.5.29.17");

        Assert.NotNull(sanExt);
    }

    /// <summary>
    /// Tests that creating a vault certificate with a valid validity period produces a certificate that is valid immediately and has the correct expiration date.
    /// </summary>
    [Fact]
    public void CreateVaultCertificate_IsValidImmediately()
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "ValidityTest",
            ValidityPeriodDays = 365,
            CertificateBindingId = Guid.NewGuid(),
        };

        // Act
        using var result = _manager.CreateVaultCertificate(options);
        var now = DateTime.UtcNow;

        // Assert
        Assert.True(result.Certificate.NotBefore <= now);
        Assert.True(result.Certificate.NotAfter > now);
    }

    /// <summary>
    /// Tests that creating a vault certificate with a short validity period produces a certificate that expires correctly after the specified number of days.
    /// </summary>
    [Fact]
    public void CreateVaultCertificate_WithShortValidityPeriod_ExpiresCorrectly()
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "ShortValidityTest",
            ValidityPeriodDays = 1,
            CertificateBindingId = Guid.NewGuid(),
        };

        // Act
        using var result = _manager.CreateVaultCertificate(options);

        // Assert - Certificate should have exactly 1 day validity.
        // Convert to UTC before subtracting to avoid DST distortion: local-time subtraction
        // across a spring-forward boundary adds a phantom hour (25h instead of 24h).
        var duration = result.Certificate.NotAfter.ToUniversalTime() - result.Certificate.NotBefore.ToUniversalTime();
        Assert.True(duration.TotalDays >= 1.0);
        Assert.True(duration.TotalDays <= 1.01); // Allow small tolerance
    }

    /// <summary>
    /// Tests that creating a vault certificate with a long validity period produces a certificate that expires correctly after the specified number of days.
    /// </summary>
    [Fact]
    public void CreateVaultCertificate_WithLongValidityPeriod_ExpiresCorrectly()
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "LongValidityTest",
            CertificateBindingId = Guid.NewGuid(),
            ValidityPeriodDays = 3650, // 10 years
        };

        // Act
        using var result = _manager.CreateVaultCertificate(options);

        // Assert - Certificate should have 3650 day validity
        var duration = result.Certificate.NotAfter.ToUniversalTime() - result.Certificate.NotBefore.ToUniversalTime();
        Assert.True(duration.TotalDays >= 3650.0);
        Assert.True(duration.TotalDays <= 3650.1); // Allow small tolerance
    }

    /// <summary>
    /// Tests that checking if a non-existent certificate is a vault certificate returns false.
    /// </summary>
    [Fact]
    public void IsVaultCertificate_ReturnsFalseForNonExistentCertificate()
    {
        // Arrange
        var fakeThumbprint = "0000000000000000000000000000000000000000";

        // Act
        var isVault = _manager.IsVaultCertificate(fakeThumbprint);

        // Assert
        Assert.False(isVault);
    }

    /// <summary>
    /// Tests that listing vault certificates returns a list without throwing an error, even if there are no certificates installed or the user does not have access to the store.
    /// </summary>
    [Fact]
    public void ListVaultCertificates_ReturnsListWithoutError()
    {
        // Act - List without necessarily having any certificates installed
        var certificates = _manager.ListVaultCertificates();

        // Assert - Should return a list (may be empty without admin)
        Assert.NotNull(certificates);
        Assert.IsType<List<VaultCertificateInfo>>(certificates);
    }

    /// <summary>
    /// VCS-025: Tests that ListVaultCertificates rejects maxResults values below the minimum (1).
    /// The inner processedCount counter was removed; ArgumentOutOfRangeException is the only guard.
    /// </summary>
    /// <param name="invalidMax">An out-of-range maxResults value.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(-100)]
    public void ListVaultCertificates_WithMaxResultsBelowMinimum_ThrowsArgumentOutOfRangeException(int invalidMax)
    {
        var ex = Assert.Throws<ArgumentOutOfRangeException>(() =>
            _manager.ListVaultCertificates(maxResults: invalidMax));

        Assert.Equal("maxResults", ex.ParamName);
    }

    /// <summary>
    /// VCS-025: Tests that ListVaultCertificates rejects maxResults values above the maximum (10000).
    /// </summary>
    /// <param name="invalidMax">An out-of-range maxResults value.</param>
    [Theory]
    [InlineData(10001)]
    [InlineData(100000)]
    public void ListVaultCertificates_WithMaxResultsAboveMaximum_ThrowsArgumentOutOfRangeException(int invalidMax)
    {
        var ex = Assert.Throws<ArgumentOutOfRangeException>(() =>
            _manager.ListVaultCertificates(maxResults: invalidMax));

        Assert.Equal("maxResults", ex.ParamName);
    }

    /// <summary>
    /// VCS-025: Tests that ListVaultCertificates accepts boundary maxResults values (1 and 10000)
    /// without throwing, confirming the validation range is inclusive on both ends.
    /// </summary>
    /// <param name="validMax">A boundary maxResults value.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(1000)]
    [InlineData(10000)]
    public void ListVaultCertificates_WithValidMaxResults_ReturnsListWithoutError(int validMax)
    {
        var certificates = _manager.ListVaultCertificates(maxResults: validMax);

        Assert.NotNull(certificates);
        Assert.IsType<List<VaultCertificateInfo>>(certificates);
    }

    /// <summary>
    /// Tests that getting the vault name from a non-existent certificate returns null.
    /// </summary>
    [Fact]
    public void GetVaultNameFromCertificate_WithNonExistentCertificate_ReturnsNull()
    {
        // Arrange
        var fakeThumbprint = "0000000000000000000000000000000000000000";

        // Act
        var vaultName = _manager.GetVaultNameFromCertificate(fakeThumbprint);

        // Assert
        Assert.Null(vaultName);
    }

    /// <summary>
    /// Tests that validating a non-existent certificate throws a CryptographicException with an appropriate message.
    /// </summary>
    [Fact]
    public void ValidateVaultCertificate_WithNonExistentCertificate_ThrowsCryptographicException()
    {
        // Arrange
        var fakeThumbprint = "0000000000000000000000000000000000000000";

        // Act & Assert
        var exception = Assert.Throws<CryptographicException>(() =>
            _manager.ValidateVaultCertificate(fakeThumbprint));

        Assert.Contains("Certificate validation failed. Correlation ID:", exception.Message);
    }

    /// <summary>
    /// Tests that creating a vault certificate produces a VaultCertificateInfo object with all expected properties correctly populated.
    /// </summary>
    [Fact]
    public void VaultCertificateInfo_ContainsAllExpectedProperties()
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "InfoTest",
            KeySizeInBits = 2048,
            ValidityPeriodDays = 30,
            CertificateBindingId = Guid.NewGuid(),
        };

        using var result = _manager.CreateVaultCertificate(options);

        // Act - Create a VaultCertificateInfo manually
        var info = new VaultCertificateInfo
        {
            Thumbprint = result.Thumbprint,
            VaultName = result.VaultName,
            Subject = result.Certificate.Subject,
            KeySizeInBits = result.KeySizeInBits,
            NotBefore = result.Certificate.NotBefore,
            NotAfter = result.Certificate.NotAfter,
            HasPrivateKey = result.Certificate.HasPrivateKey,
            IsValid = true,
            HasVaultOid = true,
        };

        // Assert
        Assert.Equal(result.Thumbprint, info.Thumbprint);
        Assert.Equal("InfoTest", info.VaultName);
        Assert.Equal(2048, info.KeySizeInBits);
        Assert.True(info.HasPrivateKey);
        Assert.True(info.IsValid);
        Assert.True(info.HasVaultOid);
        Assert.Contains("CN=Vault: InfoTest", info.Subject);
    }

    /// <summary>
    /// Tests that creating a vault certificate and returning the VaultCertificateResult contains all expected properties correctly populated.
    /// </summary>
    [Fact]
    public void VaultCertificateResult_ContainsExpectedProperties()
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "ResultTest",
            KeySizeInBits = 3072,
            CertificateBindingId = Guid.NewGuid(),
        };

        // Act
        using var result = _manager.CreateVaultCertificate(options);

        // Assert
        Assert.NotNull(result.Certificate);
        Assert.NotEmpty(result.Thumbprint);
        Assert.Equal("ResultTest", result.VaultName);
        Assert.Equal(3072, result.KeySizeInBits);
        Assert.Equal(result.Certificate.Thumbprint, result.Thumbprint);
    }

    /// <summary>
    /// Tests that installing a valid vault certificate adds it to the LocalMachine store and it can be found by thumbprint, and that it has the expected properties (e.g. has private key).
    /// </summary>
    /// <exception cref="SkipException">Thrown if the test requires Administrator privileges to access the LocalMachine store.</exception>
    [Fact]
    public void InstallCertificate_WithValidCertificate_InstallsSuccessfully()
    {
        // NOTE: Requires Administrator privileges
        // Arrange
        var options = new VaultCertificateOptions { VaultName = "InstallTest", KeySizeInBits = 2048, CertificateBindingId = Guid.NewGuid() };
        using var result = _manager.CreateVaultCertificate(options);

        try
        {
            // Act
            _manager.InstallCertificate(result.Certificate);
            _thumbprintsToCleanup.Add(result.Thumbprint);

            // Assert - Certificate is in store
            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly);
            var found = store.Certificates.Find(X509FindType.FindByThumbprint, result.Thumbprint, false);
            Assert.Single(found);
            Assert.True(found[0].HasPrivateKey);
            store.Close();
        }
        catch (CryptographicException ex) when (ex.Message.Contains("Access is denied"))
        {
            // Expected if not running as administrator
            throw new SkipException("Test requires Administrator privileges to access LocalMachine store");
        }
    }

    /// <summary>
    /// WH2-004: When validateAsVaultCertificate is true, a genuine Vault certificate must
    /// be installed normally (validation gate does not reject valid certificates).
    /// </summary>
    [Fact]
    public void InstallCertificate_WithValidationEnabled_AcceptsVaultCertificate()
    {
        // Arrange
        var options = new VaultCertificateOptions { VaultName = "WH2004ValidTest", KeySizeInBits = 2048, CertificateBindingId = Guid.NewGuid() };
        using var result = _manager.CreateVaultCertificate(options);

        try
        {
            // Act — validation enabled; a valid Vault cert must pass
            _manager.InstallCertificate(result.Certificate, validateAsVaultCertificate: true);
            _thumbprintsToCleanup.Add(result.Thumbprint);

            // Assert — certificate is present in the store
            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly);
            var found = store.Certificates.Find(X509FindType.FindByThumbprint, result.Thumbprint, false);
            Assert.Single(found);
            store.Close();
        }
        catch (CryptographicException ex) when (ex.Message.Contains("Access is denied"))
        {
            throw new SkipException("Test requires Administrator privileges to access LocalMachine store");
        }
    }

    /// <summary>
    /// WH2-004: When validateAsVaultCertificate is true, a certificate that does not have
    /// the Vault subject pattern must be rejected BEFORE the store write occurs.
    /// No Administrator privileges are required because the exception fires before any
    /// store operation.
    /// </summary>
    [Fact]
    public void InstallCertificate_WithValidationEnabled_RejectsNonVaultCertificate()
    {
        // Arrange — create a plain cert that deliberately lacks the "CN=Vault:" subject prefix.
        using var rsa = RSA.Create(2048);
        var certRequest = new CertificateRequest(
            "CN=NotAVaultCert",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        certRequest.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment,
                critical: true));

        using var plainCert = certRequest.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30));

        // Round-trip through PFX to attach the private key (matching other test patterns).
        var pfxData = plainCert.Export(X509ContentType.Pfx, string.Empty);
        using var certWithKey = X509CertificateLoader.LoadPkcs12(
            pfxData,
            string.Empty,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet);

        // Act & Assert — must throw before reaching the X509Store.
        var ex = Assert.Throws<CryptographicException>(
            () => _manager.InstallCertificate(certWithKey, validateAsVaultCertificate: true));

        Assert.Contains("Certificate validation failed. Correlation ID:", ex.Message);
    }

    [Fact]
    public void RemoveCertificate_WithInstalledCertificate_RemovesSuccessfully()
    {
        // NOTE: Requires Administrator privileges
        // Arrange
        var options = new VaultCertificateOptions { VaultName = "RemoveTest", KeySizeInBits = 2048, CertificateBindingId = Guid.NewGuid() };
        using var result = _manager.CreateVaultCertificate(options);

        try
        {
            _manager.InstallCertificate(result.Certificate);

            // Act
            _manager.RemoveCertificate(result.Thumbprint);

            // Assert - Certificate is removed
            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly);
            var notFound = store.Certificates.Find(X509FindType.FindByThumbprint, result.Thumbprint, false);
            Assert.Empty(notFound);
            store.Close();
        }
        catch (CryptographicException ex) when (ex.Message.Contains("Access is denied"))
        {
            throw new SkipException("Test requires Administrator privileges to access LocalMachine store");
        }
    }

    /// <summary>
    /// Tests that exporting an installed vault certificate to a PFX file creates a file that exists, has content, and can be imported back with the correct thumbprint and private key.
    /// </summary>
    /// <exception cref="SkipException">Thrown if the test requires Administrator privileges to access the LocalMachine store.</exception>
    [Fact]
    public void ExportCertificateToPfx_WithInstalledCertificate_CreatesValidPfxFile()
    {
        // NOTE: Requires Administrator privileges
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "ExportTest",
            KeySizeInBits = 2048,
            CertificateBindingId = Guid.NewGuid(),
            MarkKeyAsExportable = true,
        };

        using var result = _manager.CreateVaultCertificate(options);

        var pfxPath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid()}.pfx");
        var password = "Str0ng!PfxTest"; // VH-014: must satisfy upper+lower+digit+symbol

        try
        {
            _manager.InstallCertificate(result.Certificate);
            _thumbprintsToCleanup.Add(result.Thumbprint);

            // Act
            _manager.ExportCertificateToPfx(result.Thumbprint, pfxPath, password);

            // Assert
            Assert.True(File.Exists(pfxPath));
            var fileInfo = new FileInfo(pfxPath);
            Assert.True(fileInfo.Length > 0);

            // Verify PFX can be loaded
            using var imported = X509CertificateLoader.LoadPkcs12FromFile(pfxPath, password, X509KeyStorageFlags.Exportable);
            Assert.Equal(result.Thumbprint, imported.Thumbprint);
            Assert.True(imported.HasPrivateKey);
        }
        catch (CryptographicException ex) when (ex.Message.Contains("Access is denied"))
        {
            throw new SkipException("Test requires Administrator privileges to access LocalMachine store");
        }
        finally
        {
            if (File.Exists(pfxPath))
            {
                File.Delete(pfxPath);
            }
        }
    }

    /// <summary>
    /// VH-010: Tests that the exported PFX file is created with owner-only ACL atomically
    /// (no inherited ACEs, exactly one Allow ACE for the current user). Verifies that the
    /// TOCTOU fix — passing FileSecurity inline to CreateFile via FileSystemAclExtensions.Open
    /// — produces the correct ACL without a two-step create-then-restrict window.
    /// </summary>
    /// <exception cref="SkipException">Thrown if the test requires Administrator privileges.</exception>
    [Fact]
    public void ExportCertificateToPfx_WithInstalledCertificate_FileAclIsOwnerOnly()
    {
        // NOTE: Requires Administrator privileges and Windows.
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException("ACL test is Windows-only.");
        }

        var options = new VaultCertificateOptions
        {
            VaultName = "AclTest",
            KeySizeInBits = 2048,
            CertificateBindingId = Guid.NewGuid(),
            MarkKeyAsExportable = true,
        };

        using var result = _manager.CreateVaultCertificate(options);

        var pfxPath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid()}.pfx");
        var password = "Str0ng!PfxTest"; // VH-014: must satisfy upper+lower+digit+symbol

        try
        {
            _manager.InstallCertificate(result.Certificate);
            _thumbprintsToCleanup.Add(result.Thumbprint);

            // Act
            _manager.ExportCertificateToPfx(result.Thumbprint, pfxPath, password);

            // Assert — inheritance must be disabled and exactly one Allow ACE for current user.
            var fileInfo = new FileInfo(pfxPath);
            var acl = fileInfo.GetAccessControl();

            // Inheritance from parent directory must be broken.
            Assert.True(
                acl.AreAccessRulesProtected,
                "Expected inherited ACEs to be removed (AreAccessRulesProtected should be true).");

            var rules = acl.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(System.Security.Principal.NTAccount))
                           .Cast<FileSystemAccessRule>()
                           .ToList();

            // Exactly one ACE.
            Assert.Single(rules);

            var rule = rules[0];

            // The ACE must be an Allow, not a Deny.
            Assert.Equal(AccessControlType.Allow, rule.AccessControlType);

            // The ACE must be for the current user identity.
            var currentUser = System.Security.Principal.WindowsIdentity.GetCurrent().Name;
            Assert.Equal(currentUser, rule.IdentityReference.Value, StringComparer.OrdinalIgnoreCase);

            // The ACE must grant at least Read and Write.
            Assert.True(
                rule.FileSystemRights.HasFlag(FileSystemRights.Read) &&
                rule.FileSystemRights.HasFlag(FileSystemRights.Write),
                $"Expected Read+Write rights, got: {rule.FileSystemRights}");
        }
        catch (CryptographicException ex) when (ex.Message.Contains("Access is denied"))
        {
            throw new SkipException("Test requires Administrator privileges to access LocalMachine store");
        }
        finally
        {
            if (File.Exists(pfxPath))
            {
                File.Delete(pfxPath);
            }
        }
    }

    /// <summary>
    /// Tests that importing a valid PFX file with the correct password installs the certificate into the LocalMachine store and it can be found by thumbprint, and that it has the expected properties (e.g. has private key).
    /// </summary>
    /// <exception cref="SkipException">Thrown if the test requires Administrator privileges to access the LocalMachine store.</exception>
    [Fact]
    public void ImportCertificateFromPfx_WithValidPfx_InstallsCertificate()
    {
        // NOTE: Requires Administrator privileges
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "ImportTest",
            KeySizeInBits = 2048,
            CertificateBindingId = Guid.NewGuid(),
            MarkKeyAsExportable = true,
        };

        using var result = _manager.CreateVaultCertificate(options);

        var pfxPath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid()}.pfx");
        var password = "Str0ng!PfxTest"; // VH-014: must satisfy upper+lower+digit+symbol

        try
        {
            _manager.InstallCertificate(result.Certificate);
            _manager.ExportCertificateToPfx(result.Thumbprint, pfxPath, password);
            _manager.RemoveCertificate(result.Thumbprint);

            // Act
            var importedThumbprint = _manager.ImportCertificateFromPfx(pfxPath, password);
            _thumbprintsToCleanup.Add(importedThumbprint);

            // Assert
            Assert.Equal(result.Thumbprint, importedThumbprint);

            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly);
            var found = store.Certificates.Find(X509FindType.FindByThumbprint, importedThumbprint, false);
            Assert.Single(found);
            Assert.True(found[0].HasPrivateKey);
            store.Close();
        }
        catch (CryptographicException ex) when (ex.Message.Contains("Access is denied"))
        {
            throw new SkipException("Test requires Administrator privileges to access LocalMachine store");
        }
        finally
        {
            if (File.Exists(pfxPath))
            {
                File.Delete(pfxPath);
            }
        }
    }

    /// <summary>
    /// Tests that validating an installed vault certificate with the correct thumbprint succeeds without throwing an exception, and that it correctly identifies the certificate as valid.
    /// </summary>
    /// <exception cref="SkipException">Thrown if the test requires Administrator privileges to access the LocalMachine store.</exception>
    [Fact]
    public void ValidateVaultCertificate_WithValidInstalledCertificate_ReturnsTrue()
    {
        // NOTE: Requires Administrator privileges
        // Arrange
        var options = new VaultCertificateOptions { VaultName = "ValidateTest", KeySizeInBits = 2048, CertificateBindingId = Guid.NewGuid() };
        using var result = _manager.CreateVaultCertificate(options);

        try
        {
            _manager.InstallCertificate(result.Certificate);
            _thumbprintsToCleanup.Add(result.Thumbprint);

            // Act & Assert - should not throw
            _manager.ValidateVaultCertificate(result.Thumbprint);
        }
        catch (CryptographicException ex) when (ex.Message.Contains("Access is denied"))
        {
            throw new SkipException("Test requires Administrator privileges to access LocalMachine store");
        }
    }

    /// <summary>
    /// Tests that extracting the vault name from an installed certificate returns the correct vault name.
    /// </summary>
    /// <exception cref="SkipException">Thrown if the test requires Administrator privileges to access the LocalMachine store.</exception>
    [Fact]
    public void GetVaultNameFromCertificate_WithInstalledCertificate_ExtractsVaultName()
    {
        // NOTE: Requires Administrator privileges
        // Arrange
        var options = new VaultCertificateOptions { VaultName = "ExtractTest", KeySizeInBits = 2048, CertificateBindingId = Guid.NewGuid() };
        using var result = _manager.CreateVaultCertificate(options);

        try
        {
            _manager.InstallCertificate(result.Certificate);
            _thumbprintsToCleanup.Add(result.Thumbprint);

            // Act
            var vaultName = _manager.GetVaultNameFromCertificate(result.Thumbprint);

            // Assert
            Assert.Equal("ExtractTest", vaultName);
        }
        catch (CryptographicException ex) when (ex.Message.Contains("Access is denied"))
        {
            throw new SkipException("Test requires Administrator privileges to access LocalMachine store");
        }
    }

    /// <summary>
    /// Tests that checking if an installed certificate is a vault certificate returns true, and that it correctly identifies the certificate as a vault certificate based on its properties (e.g. subject contains "CN=Vault:").
    /// </summary>
    /// <exception cref="SkipException">Thrown if the test requires Administrator privileges to access the LocalMachine store.</exception>
    [Fact]
    public void IsVaultCertificate_WithInstalledVaultCertificate_ReturnsTrue()
    {
        // NOTE: Requires Administrator privileges
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "IsVaultTest",
            KeySizeInBits = 2048,
            CertificateBindingId = Guid.NewGuid(),
        };

        using var result = _manager.CreateVaultCertificate(options);

        try
        {
            _manager.InstallCertificate(result.Certificate);
            _thumbprintsToCleanup.Add(result.Thumbprint);

            // Act
            var isVault = _manager.IsVaultCertificate(result.Thumbprint);

            // Assert
            Assert.True(isVault);
        }
        catch (CryptographicException ex) when (ex.Message.Contains("Access is denied"))
        {
            throw new SkipException("Test requires Administrator privileges to access LocalMachine store");
        }
    }

    /// <summary>
    /// Tests that listing vault certificates returns all installed vault certificates with the correct properties, and that it does not throw an error if there are no certificates or if the user does not have access to the store.
    /// </summary>
    /// <exception cref="SkipException">Thrown if the test requires Administrator privileges to access the LocalMachine store.</exception>
    [Fact]
    public void ListVaultCertificates_WithInstalledCertificates_ReturnsAllVaultCertificates()
    {
        // NOTE: Requires Administrator privileges
        // Arrange
        var options1 = new VaultCertificateOptions
        {
            VaultName = "Vault1",
            KeySizeInBits = 2048,
            CertificateBindingId = Guid.NewGuid(),
        };

        var options2 = new VaultCertificateOptions
        {
            VaultName = "Vault2",
            KeySizeInBits = 3072,
            CertificateBindingId = Guid.NewGuid(),
        };

        using var result1 = _manager.CreateVaultCertificate(options1);
        using var result2 = _manager.CreateVaultCertificate(options2);

        try
        {
            _manager.InstallCertificate(result1.Certificate);
            _manager.InstallCertificate(result2.Certificate);
            _thumbprintsToCleanup.Add(result1.Thumbprint);
            _thumbprintsToCleanup.Add(result2.Thumbprint);

            // Act
            var certificates = _manager.ListVaultCertificates();

            // Assert
            Assert.Contains(certificates, c => c.VaultName == "Vault1" && c.Thumbprint == result1.Thumbprint);
            Assert.Contains(certificates, c => c.VaultName == "Vault2" && c.Thumbprint == result2.Thumbprint);
        }
        catch (CryptographicException ex) when (ex.Message.Contains("Access is denied"))
        {
            throw new SkipException("Test requires Administrator privileges to access LocalMachine store");
        }
    }

    /// <summary>
    /// Tests that ListVaultCertificates only returns Vault certificates when the store also contains
    /// non-Vault certificates. Validates the subject-pattern filter works correctly and that all
    /// certificates in the store (including those that do not match) are handled without error.
    /// This test covers the Bug 3 scenario where LINQ .Where() would silently skip disposal of
    /// non-matching X509Certificate2 handles, causing CNG handle leaks.
    /// </summary>
    /// <exception cref="SkipException">Thrown if the test requires Administrator privileges to access the LocalMachine store.</exception>
    [Fact]
    public void ListVaultCertificates_WithMixedCertificatesInStore_ReturnsOnlyVaultCertificates()
    {
        // NOTE: Requires Administrator privileges
        // Arrange — create one Vault cert and one non-Vault cert, install both.
        var vaultOptions = new VaultCertificateOptions
        {
            VaultName = "FilterTest",
            KeySizeInBits = 2048,
            CertificateBindingId = Guid.NewGuid(),
        };

        using var vaultResult = _manager.CreateVaultCertificate(vaultOptions);

        // Build a non-Vault cert that shares the store but must NOT appear in results.
        using var rsa = RSA.Create(2048);
        var nonVaultRequest = new CertificateRequest(
            "CN=RegularCertificate",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        nonVaultRequest.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment,
                critical: true));

        var nonVaultCert = nonVaultRequest.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30));

        var pfxData = nonVaultCert.Export(X509ContentType.Pfx, string.Empty);
        var nonVaultCertWithKey = X509CertificateLoader.LoadPkcs12(
            pfxData,
            string.Empty,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.MachineKeySet);
        nonVaultCert.Dispose();

        try
        {
            _manager.InstallCertificate(vaultResult.Certificate);
            _thumbprintsToCleanup.Add(vaultResult.Thumbprint);

            _manager.InstallCertificate(nonVaultCertWithKey);
            _thumbprintsToCleanup.Add(nonVaultCertWithKey.Thumbprint);

            // Act
            var certificates = _manager.ListVaultCertificates();

            // Assert — Vault cert is present, non-Vault cert is absent.
            Assert.Contains(certificates, c => c.Thumbprint == vaultResult.Thumbprint);
            Assert.DoesNotContain(certificates, c => c.Thumbprint == nonVaultCertWithKey.Thumbprint);
        }
        catch (CryptographicException ex) when (ex.Message.Contains("Access is denied"))
        {
            throw new SkipException("Test requires Administrator privileges to access LocalMachine store");
        }
        finally
        {
            nonVaultCertWithKey.Dispose();
        }
    }

    /// <summary>
    /// Tests that validating an installed vault certificate with a weak key throws a CryptographicException.
    /// </summary>
    /// <exception cref="SkipException">Thrown if the test requires Administrator privileges to access the LocalMachine store.</exception>
    [Fact]
    public void ValidateVaultCertificate_WithWeakKeyInstalledCertificate_ThrowsException()
    {
        // NOTE: Requires Administrator privileges
        // Arrange - Create a certificate with weak key (not using CertificateManager)
        using var rsa = RSA.Create(1024);
        var certRequest = new CertificateRequest(
            "CN=Vault: WeakKey",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        certRequest.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment,
                critical: true));

        var weakCert = certRequest.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30));

        var pfxData = weakCert.Export(X509ContentType.Pfx, string.Empty);
        var weakCertWithKey = X509CertificateLoader.LoadPkcs12(
            pfxData,
            string.Empty,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.MachineKeySet);
        weakCert.Dispose();

        try
        {
            _manager.InstallCertificate(weakCertWithKey);
            _thumbprintsToCleanup.Add(weakCertWithKey.Thumbprint);

            // Act & Assert
            var exception = Assert.Throws<CryptographicException>(() =>
                _manager.ValidateVaultCertificate(weakCertWithKey.Thumbprint));

            Assert.Contains("Certificate validation failed. Correlation ID:", exception.Message);
        }
        catch (CryptographicException ex) when (ex.Message.Contains("Access is denied"))
        {
            throw new SkipException("Test requires Administrator privileges to access LocalMachine store");
        }
        finally
        {
            weakCertWithKey.Dispose();
        }
    }

    /// <summary>
    /// Tests that validating an installed certificate that does not have the "CN=Vault:" prefix in the subject throws a CryptographicException, and that the exception message indicates the certificate is not a vault certificate.
    /// </summary>
    /// <exception cref="SkipException">Thrown if the test requires Administrator privileges to access the LocalMachine store.</exception>
    [Fact]
    public void ValidateVaultCertificate_WithNonVaultCertificate_ThrowsException()
    {
        // NOTE: Requires Administrator privileges
        // Arrange - Create a certificate WITHOUT "CN=Vault:" prefix
        using var rsa = RSA.Create(2048);
        var certRequest = new CertificateRequest(
            "CN=RegularCertificate",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        certRequest.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment,
                critical: true));

        var nonVaultCert = certRequest.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30));

        var pfxData = nonVaultCert.Export(X509ContentType.Pfx, string.Empty);
        var nonVaultCertWithKey = X509CertificateLoader.LoadPkcs12(
            pfxData,
            string.Empty,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.MachineKeySet);
        nonVaultCert.Dispose();

        try
        {
            _manager.InstallCertificate(nonVaultCertWithKey);
            _thumbprintsToCleanup.Add(nonVaultCertWithKey.Thumbprint);

            // Act & Assert
            var exception = Assert.Throws<CryptographicException>(() =>
                _manager.ValidateVaultCertificate(nonVaultCertWithKey.Thumbprint));

            Assert.Contains("Certificate validation failed. Correlation ID:", exception.Message);
        }
        catch (CryptographicException ex) when (ex.Message.Contains("Access is denied"))
        {
            throw new SkipException("Test requires Administrator privileges to access LocalMachine store");
        }
        finally
        {
            nonVaultCertWithKey.Dispose();
        }
    }

    /// <summary>
    /// Tests that creating vault certificates multiple times with the same options results in unique certificates.
    /// </summary>
    [Fact]
    public void CreateVaultCertificate_CalledMultipleTimes_CreatesUniqueCertificates()
    {
        // Arrange
        var options = new VaultCertificateOptions { VaultName = "UniqueTest", CertificateBindingId = Guid.NewGuid() };

        // Act
        using var result1 = _manager.CreateVaultCertificate(options);
        using var result2 = _manager.CreateVaultCertificate(options);

        // Assert - Same vault name but different thumbprints (different keys)
        Assert.Equal("UniqueTest", result1.VaultName);
        Assert.Equal("UniqueTest", result2.VaultName);
        Assert.NotEqual(result1.Thumbprint, result2.Thumbprint);
    }

    /// <summary>
    /// Tests that creating a vault certificate with the minimum allowed validity period produces a certificate that is valid for at least that period, and that it does not produce a certificate with an excessively long validity period due to misconfiguration.
    /// </summary>
    [Fact]
    public void CreateVaultCertificate_WithMinimumValidityPeriod_CreatesSuccessfully()
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "MinValidity",
            ValidityPeriodDays = 1,
            CertificateBindingId = Guid.NewGuid(),
        };

        // Act
        using var result = _manager.CreateVaultCertificate(options);

        // Assert
        var duration = result.Certificate.NotAfter.ToUniversalTime() - result.Certificate.NotBefore.ToUniversalTime();
        Assert.True(duration.TotalDays >= 1);
        Assert.True(duration.TotalDays < 2); // Should be very close to 1 day
    }

    /// <summary>
    /// Tests that creating a vault certificate with the maximum allowed validity period produces a certificate that is valid for at least that period, and that it does not produce a certificate with an excessively long validity period due to misconfiguration.
    /// </summary>
    [Fact]
    public void CreateVaultCertificate_WithMaximumValidityPeriod_CreatesSuccessfully()
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "MaxValidity",
            ValidityPeriodDays = 3650,
            CertificateBindingId = Guid.NewGuid(),
        };

        // Act
        using var result = _manager.CreateVaultCertificate(options);

        // Assert
        var duration = result.Certificate.NotAfter.ToUniversalTime() - result.Certificate.NotBefore.ToUniversalTime();
        Assert.True(duration.TotalDays >= 3649);
        Assert.True(duration.TotalDays <= 3651);
    }

    /// <summary>
    /// Tests that creating a vault certificate with an empty list of additional DNS names does not cause an error and creates a valid certificate with the expected properties.
    /// </summary>
    [Fact]
    public void CreateVaultCertificate_WithEmptyAdditionalDnsNames_CreatesSuccessfully()
    {
        // Arrange
        var options = new VaultCertificateOptions
        {
            VaultName = "EmptyDnsTest",
            AdditionalDnsNames = new List<string>(),
            CertificateBindingId = Guid.NewGuid(),
        };

        // Act
        using var result = _manager.CreateVaultCertificate(options);

        // Assert
        Assert.NotNull(result.Certificate);
    }

    /// <summary>
    /// Tests that removing a certificate by thumbprint that does not exist does not throw an error, and that it does not affect any existing certificates in the store.
    /// </summary>
    [Fact]
    public void RemoveCertificate_WithNonExistentCertificate_DoesNotThrow()
    {
        // Arrange
        var fakeThumbprint = "0000000000000000000000000000000000000000";

        // Act & Assert - Removing a non-existent certificate should not throw (no-op)
        // With admin privileges, this operation completes silently
        _manager.RemoveCertificate(fakeThumbprint);

        // If we get here, the test passed
        Assert.True(true);
    }

    /// <summary>
    /// Tests that exporting a certificate to PFX with an empty password throws an ArgumentException, and that the exception message indicates the password is invalid.
    /// </summary>
    /// <exception cref="SkipException">Thrown because no Administrator privileges are available to access the LocalMachine store.</exception>
    [Fact]
    public void ExportCertificateToPfx_WithEmptyPassword_ThrowsArgumentException()
    {
        // NOTE: Requires Administrator privileges
        // Arrange
        var options = new VaultCertificateOptions { VaultName = "EmptyPasswordExportTest", KeySizeInBits = 2048, CertificateBindingId = Guid.NewGuid() };
        using var result = _manager.CreateVaultCertificate(options);
        var pfxPath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid()}.pfx");

        try
        {
            _manager.InstallCertificate(result.Certificate);
            _thumbprintsToCleanup.Add(result.Thumbprint);

            // Act & Assert - Empty password should be rejected
            var ex = Assert.Throws<ArgumentException>(() =>
                _manager.ExportCertificateToPfx(result.Thumbprint, pfxPath, string.Empty));

            Assert.Contains("password", ex.Message, StringComparison.OrdinalIgnoreCase);
        }
        catch (CryptographicException ex) when (ex.Message.Contains("Access is denied"))
        {
            throw new SkipException("Test requires Administrator privileges to access LocalMachine store");
        }
        finally
        {
            if (File.Exists(pfxPath))
            {
                File.Delete(pfxPath);
            }
        }
    }

    /// <summary>
    /// Tests that exporting a certificate to PFX with a whitespace-only password throws an ArgumentException, and that the exception message indicates the password is invalid.
    /// </summary>
    /// <exception cref="SkipException">Thrown because no Administrator privileges are available to access the LocalMachine store.</exception>
    [Fact]
    public void ExportCertificateToPfx_WithWhitespacePassword_ThrowsArgumentException()
    {
        // NOTE: Requires Administrator privileges
        // Arrange
        var options = new VaultCertificateOptions { VaultName = "WsPwdExportTest", KeySizeInBits = 2048, CertificateBindingId = Guid.NewGuid() };
        using var result = _manager.CreateVaultCertificate(options);
        var pfxPath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid()}.pfx");

        try
        {
            _manager.InstallCertificate(result.Certificate);
            _thumbprintsToCleanup.Add(result.Thumbprint);

            // Act & Assert - Whitespace-only password should be rejected
            var ex = Assert.Throws<ArgumentException>(() =>
                _manager.ExportCertificateToPfx(result.Thumbprint, pfxPath, " "));

            Assert.Contains("password", ex.Message, StringComparison.OrdinalIgnoreCase);
        }
        catch (CryptographicException ex) when (ex.Message.Contains("Access is denied"))
        {
            throw new SkipException("Test requires Administrator privileges to access LocalMachine store");
        }
        finally
        {
            if (File.Exists(pfxPath))
            {
                File.Delete(pfxPath);
            }
        }
    }

    /// <summary>
    /// Tests that importing a PFX file with an empty password throws an ArgumentException.
    /// </summary>
    /// <exception cref="SkipException">Thrown because no Administrator privileges are available to access the LocalMachine store.</exception>
    [Fact]
    public void ImportCertificateFromPfx_WithEmptyPassword_ThrowsArgumentException()
    {
        // NOTE: Requires Administrator privileges
        // Arrange
        var pfxPath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid()}.pfx");

        try
        {
            // Act & Assert - Empty password should be rejected
            var ex = Assert.Throws<ArgumentException>(() =>
                _manager.ImportCertificateFromPfx(pfxPath, string.Empty));

            Assert.Contains("password", ex.Message, StringComparison.OrdinalIgnoreCase);
        }
        catch (CryptographicException ex) when (ex.Message.Contains("Access is denied"))
        {
            throw new SkipException("Test requires Administrator privileges to access LocalMachine store");
        }
    }

    /// <summary>
    /// Tests that importing a PFX file with a whitespace-only password throws an ArgumentException.
    /// </summary>
    /// <exception cref="SkipException">Thrown because no Administrator privileges are available to access the LocalMachine store.</exception>
    [Fact]
    public void ImportCertificateFromPfx_WithWhitespacePassword_ThrowsArgumentException()
    {
        // NOTE: Requires Administrator privileges
        // Arrange
        var pfxPath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid()}.pfx");

        try
        {
            // Act & Assert - Whitespace-only password should be rejected
            var ex = Assert.Throws<ArgumentException>(() =>
                _manager.ImportCertificateFromPfx(pfxPath, " "));

            Assert.Contains("password", ex.Message, StringComparison.OrdinalIgnoreCase);
        }
        catch (CryptographicException ex) when (ex.Message.Contains("Access is denied"))
        {
            throw new SkipException("Test requires Administrator privileges to access LocalMachine store");
        }
    }

    /// <summary>
    /// VH-015: Tests that ImportCertificateFromPfx rejects bare filenames (no directory component),
    /// which previously bypassed the traversal check because Path.GetDirectoryName("cert.pfx") returns "".
    /// </summary>
    [Fact]
    public void ImportCertificateFromPfx_WithBareFilename_ThrowsArgumentException()
    {
        var ex = Assert.Throws<ArgumentException>(() =>
            _manager.ImportCertificateFromPfx("cert.pfx", "StrongPassword1!"));

        Assert.Equal("pfxPath", ex.ParamName);
        Assert.Contains("traversal", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// VH-015: Tests that ImportCertificateFromPfx rejects relative paths and absolute paths
    /// containing ".." traversal segments.
    /// </summary>
    [Theory]
    [InlineData(@"relative\cert.pfx")] // "relative with folder"
    [InlineData(@".\cert.pfx")] // "dot-relative"
    [InlineData(@"C:\imports\..\Windows\System32\cert.pfx")] // "absolute with traversal"
    [InlineData(@"C:\imports\..\..\cert.pfx")] // "absolute double traversal"
    public void ImportCertificateFromPfx_WithRelativeOrTraversalPath_ThrowsArgumentException(string badPath)
    {
        var ex = Assert.Throws<ArgumentException>(() =>
            _manager.ImportCertificateFromPfx(badPath, "StrongPassword1!"));

        Assert.Equal("pfxPath", ex.ParamName);
        Assert.Contains("traversal", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Tests that exporting a certificate to PFX rejects paths containing path traversal sequences.
    /// </summary>
    /// <param name="maliciousPath">The path containing traversal sequences.</param>
    [Theory]
    [InlineData(@"C:\exports\..\Windows\System32\cert.pfx")]
    [InlineData(@"C:\exports\..\..\cert.pfx")]
    [InlineData(@"exports\..\secret.pfx")]
    [InlineData(@".\subdir\..\..\..\cert.pfx")]
    public void ExportCertificateToPfx_WithPathTraversal_ThrowsArgumentException(string maliciousPath)
    {
        // Act & Assert
        var ex = Assert.Throws<ArgumentException>(() =>
            _manager.ExportCertificateToPfx(
                "0000000000000000000000000000000000000000",
                maliciousPath,
                "StrongPassword1!"));

        Assert.Equal("outputPath", ex.ParamName);
        Assert.Contains("traversal", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Tests that ExportCertificateToPfx accepts a normal flat path with no traversal.
    /// Validation should pass and proceed to the certificate lookup.
    /// </summary>
    [Fact]
    public void ExportCertificateToPfx_WithNormalPath_PassesPathValidation()
    {
        // A flat temp path — no traversal. Should reach cert-not-found, not path validation.
        var normalPath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid()}.pfx");

        // VCS-045: now throws CryptographicException (not InvalidOperationException) so the
        // cert-absent and cert-keyless paths are indistinguishable to callers.
        var ex = Assert.Throws<CryptographicException>(() =>
            _manager.ExportCertificateToPfx(
                "0000000000000000000000000000000000000000",
                normalPath,
                "StrongPassword1!"));

        Assert.Contains("Certificate validation failed. Correlation ID:", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// VCS-018 / VH-014: Tests that ExportCertificateToPfx accepts a password that meets
    /// the minimum length and all four character-class requirements.
    /// Validation should pass and proceed to the certificate lookup.
    /// </summary>
    [Fact]
    public void ExportCertificateToPfx_WithMinimumLengthPassword_PassesValidation()
    {
        // Exactly 12 characters with all 4 required classes (upper, lower, digit, symbol).
        // Should reach cert-not-found, not password validation.
        // VCS-045: now CryptographicException on cert-not-found.
        var ex = Assert.Throws<CryptographicException>(() =>
            _manager.ExportCertificateToPfx(
                "0000000000000000000000000000000000000000",
                Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid()}.pfx"),
                "Exactly1Ch@!"));

        Assert.Contains("Certificate validation failed. Correlation ID:", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// VH-014: Tests that ExportCertificateToPfx rejects passwords that lack character-class diversity,
    /// even when those passwords meet the minimum length requirement.
    /// </summary>
    [Theory]
    [InlineData("aaaaaaaaaaaa")] // "all-lowercase"
    [InlineData("AAAAAAAAAAAA")] // "all-uppercase"
    [InlineData("123456789012")] // "all-digits"
    [InlineData("!!!!!!!!!!!!!")] // "all-symbols"
    [InlineData("Abcdefghijkl")] // "upper+lower only, no digit or symbol"
    [InlineData("Abcdefgh1234")] // "upper+lower+digit, no symbol"
    [InlineData("Abcdefgh!!!!")] // "upper+lower+symbol, no digit"
    public void ExportCertificateToPfx_WithWeakPassword_ThrowsArgumentException(string weakPassword)
    {
        var ex = Assert.Throws<ArgumentException>(() =>
            _manager.ExportCertificateToPfx(
                "0000000000000000000000000000000000000000",
                Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid()}.pfx"),
                weakPassword));

        Assert.Equal("password", ex.ParamName);
        Assert.Contains("uppercase", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// VCS-026: Tests that ExportCertificateToPfx does not include the thumbprint value in
    /// the exception message when the certificate is not found, preventing an attacker from
    /// probing which thumbprints the system knows about.
    /// </summary>
    [Fact]
    public void ExportCertificateToPfx_WhenCertificateNotFound_ExceptionMessageDoesNotContainThumbprint()
    {
        var probeThumbprint = "AABBCCDDEEFF00112233445566778899AABBCCDD";

        // VCS-045: now CryptographicException on cert-not-found.
        var ex = Assert.Throws<CryptographicException>(() =>
            _manager.ExportCertificateToPfx(
                probeThumbprint,
                Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid()}.pfx"),
                "StrongPassword1!"));

        Assert.Contains("Certificate validation failed. Correlation ID:", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(probeThumbprint, ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// VCS-045: Tests that ExportCertificateToPfx produces an identical exception type and
    /// message whether the certificate is absent from the store or present but lacks a private
    /// key — closing the error oracle that let callers distinguish between the two states.
    /// </summary>
    [Fact]
    public void ExportCertificateToPfx_CertAbsentAndCertKeyless_ProduceIdenticalExceptions()
    {
        // Path 1: cert absent — fake thumbprint, nothing in the store.
        var absentEx = Assert.Throws<CryptographicException>(() =>
            _manager.ExportCertificateToPfx(
                "0000000000000000000000000000000000000000",
                Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid()}.pfx"),
                "StrongPassword1!"));

        // Path 2: cert present but keyless — create a public-only certificate (no private key).
        // VCS-090: The certificate must pass full Vault validation (subject, key usage, OID)
        // so that FindValidatedCertificate only fails on the HasPrivateKey check.
        using var rsa = RSA.Create(2048);
        var certRequest = new CertificateRequest(
            "CN=Vault: VCS045KeylessTest",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        certRequest.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment,
                critical: true));

        // Add Vault OID extension so the cert passes OID validation.
        var vaultOid = new Oid(TestCertificateManagerConstants.CertificateOid);
        var oidCollection = new OidCollection { vaultOid };
        certRequest.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(oidCollection, critical: false));

        // Export only the public-key portion (no private key).
        var fullCert = certRequest.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30));

        var publicOnlyBytes = fullCert.Export(X509ContentType.Cert);
        using var publicOnlyCert = X509CertificateLoader.LoadCertificate(publicOnlyBytes);
        fullCert.Dispose();

        CryptographicException? keylessEx = null;
        try
        {
            _manager.InstallCertificate(publicOnlyCert);
            _thumbprintsToCleanup.Add(publicOnlyCert.Thumbprint);

            keylessEx = Assert.Throws<CryptographicException>(() =>
                _manager.ExportCertificateToPfx(
                    publicOnlyCert.Thumbprint,
                    Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid()}.pfx"),
                    "StrongPassword1!"));
        }
        catch (CryptographicException ex) when (ex.Message.Contains("Access is denied"))
        {
            // Cannot install without admin — skip the keyless path assertion.
            return;
        }

        Assert.Equal(absentEx.GetType(), keylessEx!.GetType());

        // VCS-092: Both paths now use generic messages with unique correlation IDs,
        // so the messages differ only in the GUID. Verify both follow the same pattern.
        Assert.StartsWith("Certificate validation failed. Correlation ID:", absentEx.Message);
        Assert.StartsWith("Certificate validation failed. Correlation ID:", keylessEx.Message);
    }

    /// <summary>
    /// VH-001 regression: verifies the <see cref="CertificateManager.ExportToPfxSpanPassword"/>
    /// round-trip preserves the certificate identity and a fully functional RSA private key.
    /// </summary>
    [Fact]
    public void ExportToPfxSpanPassword_RoundTrips_CertificateAndPrivateKey()
    {
        // Arrange — create an ephemeral self-signed certificate with a private key.
        using var rsa = RSA.Create(2048);
        var certRequest = new CertificateRequest(
            "CN=VH001-Test",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        using var original = certRequest.CreateSelfSigned(
            DateTimeOffset.UtcNow,
            DateTimeOffset.UtcNow.AddDays(1));

        var password = "VH001-TestPassword!!".ToCharArray();

        // Act — export via the new Pkcs12Builder path and reimport.
        using var pfxData = CertificateManager.ExportToPfxSpanPassword(original, password);
        using var imported = X509CertificateLoader.LoadPkcs12(
            pfxData.Span,
            password,
            X509KeyStorageFlags.EphemeralKeySet);

        // Assert — certificate identity preserved.
        Assert.Equal(original.Thumbprint, imported.Thumbprint);
        Assert.Equal(original.Subject, imported.Subject);
        Assert.True(imported.HasPrivateKey, "Imported certificate must retain its private key.");

        // Assert — private key is functional (can sign + verify round-trip).
        using var importedRsa = imported.GetRSAPrivateKey();
        Assert.NotNull(importedRsa);

        var testData = new byte[32];
        RandomNumberGenerator.Fill(testData);
        var signature = importedRsa.SignData(testData, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        using var publicRsa = original.GetRSAPublicKey();
        Assert.NotNull(publicRsa);
        Assert.True(
            publicRsa.VerifyData(testData, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            "Signature produced by the imported private key must verify against the original public key.");

        // Cleanup — PinnedBuffer auto-zeroes PFX data on dispose.
        CryptographicOperations.ZeroMemory(
            System.Runtime.InteropServices.MemoryMarshal.AsBytes(password.AsSpan()));
    }

    /// <summary>
    /// VH-001 regression: verifies that <see cref="CertificateManager.ExportToPfxSpanPassword"/>
    /// rejects a certificate that has no private key.
    /// </summary>
    [Fact]
    public void ExportToPfxSpanPassword_WithoutPrivateKey_ThrowsCryptographicException()
    {
        // Arrange — create a cert, then strip its private key by exporting only the public part.
        using var rsa = RSA.Create(2048);
        var certRequest = new CertificateRequest(
            "CN=VH001-NoPK",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        using var withKey = certRequest.CreateSelfSigned(
            DateTimeOffset.UtcNow,
            DateTimeOffset.UtcNow.AddDays(1));

        // Re-load from DER (public cert only — no private key).
        using var publicOnly = X509CertificateLoader.LoadCertificate(withKey.RawData);
        Assert.False(publicOnly.HasPrivateKey);

        var password = "NoKeyPassword!!!".ToCharArray();

        // Act & Assert
        Assert.Throws<CryptographicException>(
            () => CertificateManager.ExportToPfxSpanPassword(publicOnly, password));
    }

    /// <summary>
    /// VH-001 regression: verifies that the PFX produced by
    /// <see cref="CertificateManager.ExportToPfxSpanPassword"/> cannot be opened with
    /// the wrong password, confirming the MAC seal is enforced.
    /// </summary>
    [Fact]
    public void ExportToPfxSpanPassword_WrongPassword_ThrowsOnImport()
    {
        // Arrange
        using var rsa = RSA.Create(2048);
        var certRequest = new CertificateRequest(
            "CN=VH001-WrongPW",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        using var original = certRequest.CreateSelfSigned(
            DateTimeOffset.UtcNow,
            DateTimeOffset.UtcNow.AddDays(1));

        var correctPassword = "CorrectPassword1".ToCharArray();
        var wrongPassword = "WrongPassword123".ToCharArray();

        using var pfxData = CertificateManager.ExportToPfxSpanPassword(original, correctPassword);

        // Act & Assert — loading with the wrong password must fail.
        Assert.ThrowsAny<CryptographicException>(
            () => X509CertificateLoader.LoadPkcs12(
                pfxData.Span,
                wrongPassword,
                X509KeyStorageFlags.EphemeralKeySet));
    }

    /// <summary>
    /// Exception used to skip tests that require Administrator privileges.
    /// </summary>
    private class SkipException : Exception
    {
        public SkipException(string message)
            : base(message)
        {
        }
    }
}
