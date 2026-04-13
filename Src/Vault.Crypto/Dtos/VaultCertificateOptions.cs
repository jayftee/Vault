// <copyright file="VaultCertificateOptions.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

using System.ComponentModel.DataAnnotations;

using Vault.Crypto.Models;

namespace Vault.Crypto.Dtos;

/// <summary>
/// Configuration options for creating Vault encryption certificates.
/// </summary>
public sealed class VaultCertificateOptions
{
    /// <summary>
    /// Default certificate validity period in days (1 year).
    /// </summary>
    public const int DefaultValidityPeriodDays = 365;

    /// <summary>
    /// Maximum certificate validity period in days (10 years).
    /// </summary>
    public const int MaxValidityPeriodDays = 3650;

    /// <summary>
    /// Gets or sets the vault name. This will be included in the certificate subject and SAN.
    /// </summary>
    [Required(AllowEmptyStrings = false)]
    [RegularExpression(@".*\S.*", ErrorMessage = "VaultName cannot be whitespace only.")]
    [StringLength(24, MinimumLength = 3)]
    public required string VaultName { get; set; }

    /// <summary>
    /// Gets or sets the RSA key size in bits. Must be 2048, 3072, or 4096.
    /// Default is 2048.
    /// </summary>
    [AllowedRsaKeySize]
    public int KeySizeInBits { get; set; } = 2048;

    /// <summary>
    /// Gets or sets the validity period in days.
    /// Default is 365 days (1 year).
    /// </summary>
    [Range(1, MaxValidityPeriodDays, ErrorMessage = "ValidityPeriodDays must be between 1 and 3650 (10 years).")]
    public int ValidityPeriodDays { get; set; } = DefaultValidityPeriodDays;

    /// <summary>
    /// Gets or sets the organization name for the certificate subject.
    /// Default is "Vault System".
    /// </summary>
    [Required(AllowEmptyStrings = false)]
    [RegularExpression(@".*\S.*", ErrorMessage = "Organization cannot be whitespace only.")]
    [StringLength(64, MinimumLength = 2)]
    public string Organization { get; set; } = "Vault System";

    /// <summary>
    /// Gets or sets the organizational unit for the certificate subject.
    /// Default is "Key Encryption".
    /// </summary>
    [Required(AllowEmptyStrings = false)]
    [RegularExpression(@".*\S.*", ErrorMessage = "OrganizationalUnit cannot be whitespace only.")]
    [StringLength(64, MinimumLength = 2)]
    public string OrganizationalUnit { get; set; } = "Key Encryption";

    /// <summary>
    /// Gets or sets additional DNS names to include in Subject Alternative Name extension.
    /// The vault name is always included automatically.
    /// </summary>
    [AdditionalDnsNames]
    public List<string> AdditionalDnsNames { get; set; } = new();

    /// <summary>
    /// Gets or sets a value indicating whether the private key is marked as exportable.
    /// Default is <see langword="false"/> (non-exportable) to follow the principle of least privilege.
    /// Set to <see langword="true"/> only when the certificate must be transferred to another machine
    /// (e.g. multi-server deployment, DR/SRM failover).
    /// </summary>
    public bool MarkKeyAsExportable { get; set; } = false;

    /// <summary>
    /// Gets or sets the certificate binding identifier (GUID).
    /// This value is embedded in the certificate and must match during decrypt operations
    /// to prevent unauthorized use of rogue certificates.
    /// </summary>
    public required Guid CertificateBindingId { get; set; }
}
