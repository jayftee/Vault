// <copyright file="VaultCertificateOptionsTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.ComponentModel.DataAnnotations;

using Vault.Crypto.Dtos;
using Vault.Crypto.Models;
using Xunit;

namespace Vault.Crypto.Test.Models;

/// <summary>
/// Unit tests for <see cref="VaultCertificateOptions"/> configuration class.
/// </summary>
public class VaultCertificateOptionsTests
{
    /// <summary>
    /// Tests that all properties can be set and retrieved correctly.
    /// </summary>
    [Fact]
    public void Properties_SetAndGet_AllValuesCorrect()
    {
        // Arrange
        var guid = Guid.NewGuid();
        var options = new VaultCertificateOptions
        {
            VaultName = "VaultName",
            KeySizeInBits = 4096,
            ValidityPeriodDays = 3650,
            Organization = "Org",
            OrganizationalUnit = "Unit",
            AdditionalDnsNames = new List<string> { "dns1", "dns2" },
            MarkKeyAsExportable = false,
            CertificateBindingId = guid,
        };

        // Assert
        Assert.Equal("VaultName", options.VaultName);
        Assert.Equal(4096, options.KeySizeInBits);
        Assert.Equal(3650, options.ValidityPeriodDays);
        Assert.Equal("Org", options.Organization);
        Assert.Equal("Unit", options.OrganizationalUnit);
        Assert.Equal(new List<string> { "dns1", "dns2" }, options.AdditionalDnsNames);
        Assert.False(options.MarkKeyAsExportable);
        Assert.Equal(guid, options.CertificateBindingId);
    }

    /// <summary>
    /// Tests that default values are set as expected.
    /// </summary>
    [Fact]
    public void DefaultValues_AreCorrect()
    {
        // Arrange
        var guid = Guid.NewGuid();
        var options = new VaultCertificateOptions { VaultName = "V", CertificateBindingId = guid };

        // Assert
        Assert.Equal(2048, options.KeySizeInBits);
        Assert.Equal(365, options.ValidityPeriodDays);
        Assert.Equal("Vault System", options.Organization);
        Assert.Equal("Key Encryption", options.OrganizationalUnit);
        Assert.Empty(options.AdditionalDnsNames);
        Assert.False(options.MarkKeyAsExportable);
        Assert.Equal(guid, options.CertificateBindingId);
    }

    /// <summary>
    /// Tests that AllowedRsaKeySizeAttribute rejects key sizes not in the allowed set (VCS-042).
    /// </summary>
    [Theory]
    [InlineData(0)]
    [InlineData(1024)]
    [InlineData(2047)]
    [InlineData(2049)]
    [InlineData(-1)]
    public void AllowedRsaKeySizeAttribute_InvalidKeySize_IsNotValid(int keySize)
    {
        var attr = new AllowedRsaKeySizeAttribute();
        Assert.False(attr.IsValid(keySize));
    }

    /// <summary>
    /// Tests that AllowedRsaKeySizeAttribute accepts the three permitted RSA key sizes (VCS-042).
    /// </summary>
    [Theory]
    [InlineData(2048)]
    [InlineData(3072)]
    [InlineData(4096)]
    public void AllowedRsaKeySizeAttribute_ValidKeySize_IsValid(int keySize)
    {
        var attr = new AllowedRsaKeySizeAttribute();
        Assert.True(attr.IsValid(keySize));
    }

    /// <summary>
    /// Tests that AllowedRsaKeySizeAttribute rejects null and non-int values (VCS-042).
    /// </summary>
    [Fact]
    public void AllowedRsaKeySizeAttribute_NullOrWrongType_IsNotValid()
    {
        var attr = new AllowedRsaKeySizeAttribute();
        Assert.False(attr.IsValid(null));
        Assert.False(attr.IsValid("2048"));
        Assert.False(attr.IsValid(2048.0));
    }

    /// <summary>
    /// Tests that VaultCertificateOptions with an invalid KeySizeInBits fails DataAnnotations validation (VCS-042).
    /// </summary>
    [Theory]
    [InlineData(0)]
    [InlineData(1024)]
    [InlineData(2049)]
    public void VaultCertificateOptions_InvalidKeySizeInBits_FailsDataAnnotationsValidation(int keySize)
    {
        var options = new VaultCertificateOptions
        {
            VaultName = "MyVault",
            CertificateBindingId = Guid.NewGuid(),
            KeySizeInBits = keySize,
        };

        var results = new List<ValidationResult>();
        var isValid = Validator.TryValidateObject(options, new ValidationContext(options), results, validateAllProperties: true);

        Assert.False(isValid);
        Assert.Contains(results, r => r.MemberNames.Contains(nameof(VaultCertificateOptions.KeySizeInBits)));
    }

    /// <summary>
    /// Tests that VaultCertificateOptions with an invalid ValidityPeriodDays fails DataAnnotations validation (VCS-042).
    /// </summary>
    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(3651)]
    public void VaultCertificateOptions_InvalidValidityPeriodDays_FailsDataAnnotationsValidation(int days)
    {
        var options = new VaultCertificateOptions
        {
            VaultName = "MyVault",
            CertificateBindingId = Guid.NewGuid(),
            ValidityPeriodDays = days,
        };

        var results = new List<ValidationResult>();
        var isValid = Validator.TryValidateObject(options, new ValidationContext(options), results, validateAllProperties: true);

        Assert.False(isValid);
        Assert.Contains(results, r => r.MemberNames.Contains(nameof(VaultCertificateOptions.ValidityPeriodDays)));
    }

    /// <summary>
    /// Tests that VaultCertificateOptions with valid KeySizeInBits and ValidityPeriodDays passes DataAnnotations validation (VCS-042).
    /// </summary>
    [Theory]
    [InlineData(2048, 1)]
    [InlineData(3072, 365)]
    [InlineData(4096, 3650)]
    public void VaultCertificateOptions_ValidKeySizeAndValidity_PassesDataAnnotationsValidation(int keySize, int days)
    {
        var options = new VaultCertificateOptions
        {
            VaultName = "MyVault",
            CertificateBindingId = Guid.NewGuid(),
            KeySizeInBits = keySize,
            ValidityPeriodDays = days,
        };

        var results = new List<ValidationResult>();
        var isValid = Validator.TryValidateObject(options, new ValidationContext(options), results, validateAllProperties: true);

        Assert.True(isValid, $"Expected valid but got: {string.Join(", ", results.Select(r => r.ErrorMessage))}");
    }

    /// <summary>
    /// Tests that AdditionalDnsNamesAttribute exposes the correct constants (VCS-043).
    /// </summary>
    [Fact]
    public void AdditionalDnsNamesAttribute_Constants_AreCorrect()
    {
        Assert.Equal(10, AdditionalDnsNamesAttribute.MaxCount);
        Assert.Equal(253, AdditionalDnsNamesAttribute.MaxDnsNameLength);
    }

    /// <summary>
    /// Tests that AdditionalDnsNamesAttribute accepts a null list (VCS-043).
    /// </summary>
    [Fact]
    public void AdditionalDnsNamesAttribute_NullList_IsValid()
    {
        var attr = new AdditionalDnsNamesAttribute();
        var ctx = new ValidationContext(new object());
        Assert.Equal(ValidationResult.Success, attr.GetValidationResult(null, ctx));
    }

    /// <summary>
    /// Tests that AdditionalDnsNamesAttribute accepts an empty list (VCS-043).
    /// </summary>
    [Fact]
    public void AdditionalDnsNamesAttribute_EmptyList_IsValid()
    {
        var attr = new AdditionalDnsNamesAttribute();
        var ctx = new ValidationContext(new object());
        Assert.Equal(ValidationResult.Success, attr.GetValidationResult(new List<string>(), ctx));
    }

    /// <summary>
    /// Tests that AdditionalDnsNamesAttribute accepts a list at the maximum count (VCS-043).
    /// </summary>
    [Fact]
    public void AdditionalDnsNamesAttribute_ExactlyMaxCount_IsValid()
    {
        var attr = new AdditionalDnsNamesAttribute();
        var ctx = new ValidationContext(new object());
        var list = Enumerable.Range(1, AdditionalDnsNamesAttribute.MaxCount)
            .Select(i => $"host{i}.example.com")
            .ToList();

        Assert.Equal(ValidationResult.Success, attr.GetValidationResult(list, ctx));
    }

    /// <summary>
    /// Tests that AdditionalDnsNamesAttribute rejects a list exceeding the maximum count (VCS-043).
    /// </summary>
    [Fact]
    public void AdditionalDnsNamesAttribute_ExceedsMaxCount_IsNotValid()
    {
        var attr = new AdditionalDnsNamesAttribute();
        var ctx = new ValidationContext(new object());
        var list = Enumerable.Range(1, AdditionalDnsNamesAttribute.MaxCount + 1)
            .Select(i => $"host{i}.example.com")
            .ToList();

        var result = attr.GetValidationResult(list, ctx);
        Assert.NotNull(result);
        Assert.Contains("10", result!.ErrorMessage);
    }

    /// <summary>
    /// Tests that AdditionalDnsNamesAttribute accepts a DNS name at the maximum length (VCS-043).
    /// </summary>
    [Fact]
    public void AdditionalDnsNamesAttribute_DnsNameAtMaxLength_IsValid()
    {
        var attr = new AdditionalDnsNamesAttribute();
        var ctx = new ValidationContext(new object());
        var longName = new string('a', AdditionalDnsNamesAttribute.MaxDnsNameLength);
        var list = new List<string> { longName };

        Assert.Equal(ValidationResult.Success, attr.GetValidationResult(list, ctx));
    }

    /// <summary>
    /// Tests that AdditionalDnsNamesAttribute rejects a DNS name exceeding the maximum length (VCS-043).
    /// </summary>
    [Fact]
    public void AdditionalDnsNamesAttribute_DnsNameExceedsMaxLength_IsNotValid()
    {
        var attr = new AdditionalDnsNamesAttribute();
        var ctx = new ValidationContext(new object());
        var tooLongName = new string('a', AdditionalDnsNamesAttribute.MaxDnsNameLength + 1);
        var list = new List<string> { tooLongName };

        var result = attr.GetValidationResult(list, ctx);
        Assert.NotNull(result);
        Assert.Contains("253", result!.ErrorMessage);
    }

    /// <summary>
    /// Tests that AdditionalDnsNamesAttribute rejects wildcard DNS names (VCS-043).
    /// </summary>
    [Theory]
    [InlineData("*.example.com")]
    [InlineData("*")]
    [InlineData("*.")]
    public void AdditionalDnsNamesAttribute_WildcardDnsName_IsNotValid(string wildcardName)
    {
        var attr = new AdditionalDnsNamesAttribute();
        var ctx = new ValidationContext(new object());
        var list = new List<string> { wildcardName };

        var result = attr.GetValidationResult(list, ctx);
        Assert.NotNull(result);
        Assert.Contains("Wildcard", result!.ErrorMessage);
    }

    /// <summary>
    /// Tests that AdditionalDnsNamesAttribute skips blank/whitespace entries (VCS-043).
    /// </summary>
    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    public void AdditionalDnsNamesAttribute_BlankEntries_AreSkipped(string blank)
    {
        var attr = new AdditionalDnsNamesAttribute();
        var ctx = new ValidationContext(new object());
        var list = new List<string> { blank };

        Assert.Equal(ValidationResult.Success, attr.GetValidationResult(list, ctx));
    }

    /// <summary>
    /// Tests that VaultCertificateOptions with too many DNS names fails DataAnnotations validation (VCS-043).
    /// </summary>
    [Fact]
    public void VaultCertificateOptions_TooManyAdditionalDnsNames_FailsValidation()
    {
        var options = new VaultCertificateOptions
        {
            VaultName = "MyVault",
            CertificateBindingId = Guid.NewGuid(),
            AdditionalDnsNames = Enumerable.Range(1, 11)
                .Select(i => $"host{i}.example.com")
                .ToList(),
        };

        var results = new List<ValidationResult>();
        var isValid = Validator.TryValidateObject(options, new ValidationContext(options), results, validateAllProperties: true);

        Assert.False(isValid);
        Assert.Contains(results, r => r.MemberNames.Contains(nameof(VaultCertificateOptions.AdditionalDnsNames)));
    }

    /// <summary>
    /// Tests that VaultCertificateOptions with a wildcard DNS name fails DataAnnotations validation (VCS-043).
    /// </summary>
    [Fact]
    public void VaultCertificateOptions_WildcardDnsName_FailsValidation()
    {
        var options = new VaultCertificateOptions
        {
            VaultName = "MyVault",
            CertificateBindingId = Guid.NewGuid(),
            AdditionalDnsNames = ["*.evil.com"],
        };

        var results = new List<ValidationResult>();
        var isValid = Validator.TryValidateObject(options, new ValidationContext(options), results, validateAllProperties: true);

        Assert.False(isValid);
        Assert.Contains(results, r => r.MemberNames.Contains(nameof(VaultCertificateOptions.AdditionalDnsNames)));
    }

    /// <summary>
    /// Tests that VaultCertificateOptions with a DNS name exceeding the length limit fails DataAnnotations validation (VCS-043).
    /// </summary>
    [Fact]
    public void VaultCertificateOptions_DnsNameTooLong_FailsValidation()
    {
        var options = new VaultCertificateOptions
        {
            VaultName = "MyVault",
            CertificateBindingId = Guid.NewGuid(),
            AdditionalDnsNames = [new string('a', 254)],
        };

        var results = new List<ValidationResult>();
        var isValid = Validator.TryValidateObject(options, new ValidationContext(options), results, validateAllProperties: true);

        Assert.False(isValid);
        Assert.Contains(results, r => r.MemberNames.Contains(nameof(VaultCertificateOptions.AdditionalDnsNames)));
    }

    /// <summary>
    /// Tests that VaultCertificateOptions with valid additional DNS names passes DataAnnotations validation (VCS-043).
    /// </summary>
    [Fact]
    public void VaultCertificateOptions_ValidAdditionalDnsNames_PassesValidation()
    {
        var options = new VaultCertificateOptions
        {
            VaultName = "MyVault",
            CertificateBindingId = Guid.NewGuid(),
            AdditionalDnsNames = ["api.example.com", "web.example.com"],
        };

        var results = new List<ValidationResult>();
        var isValid = Validator.TryValidateObject(options, new ValidationContext(options), results, validateAllProperties: true);

        Assert.True(isValid, $"Expected valid but got: {string.Join(", ", results.Select(r => r.ErrorMessage))}");
    }
}
