// <copyright file="AllowedRsaKeySizeAttribute.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

using System.ComponentModel.DataAnnotations;

namespace Vault.Crypto.Models;

/// <summary>
/// Validates that an RSA key size is one of the permitted values: 2048, 3072, or 4096 bits (VCS-042).
/// </summary>
/// <remarks>
/// <c>[Range]</c> cannot express an allow-list of discrete values, so this attribute encodes
/// the same constraint that <see cref="Services.CertificateManager.CreateVaultCertificate"/>
/// enforces procedurally, giving defense-in-depth validation at the DTO layer.
/// </remarks>
[AttributeUsage(AttributeTargets.Property | AttributeTargets.Field | AttributeTargets.Parameter, AllowMultiple = false)]
public sealed class AllowedRsaKeySizeAttribute : ValidationAttribute
{
    /// <summary>The set of RSA key sizes that are permitted by this attribute.</summary>
    public static readonly IReadOnlyList<int> AllowedSizes = [2048, 3072, 4096];

    /// <summary>
    /// Initializes a new instance of the <see cref="AllowedRsaKeySizeAttribute"/> class.
    /// </summary>
    public AllowedRsaKeySizeAttribute()
        : base("KeySizeInBits must be 2048, 3072, or 4096.")
    {
    }

    /// <inheritdoc/>
    public override bool IsValid(object? value)
    {
        if (value is not int keySize)
        {
            return false;
        }

        return AllowedSizes.Contains(keySize);
    }

    /// <inheritdoc/>
    public override string FormatErrorMessage(string name)
    {
        return $"{name} must be one of the following values: {string.Join(", ", AllowedSizes)}.";
    }
}
