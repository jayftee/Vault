// <copyright file="AdditionalDnsNamesAttribute.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

using System.ComponentModel.DataAnnotations;

namespace Vault.Crypto.Models;

/// <summary>
/// Validates that an <see cref="IList{T}"/> of DNS name strings satisfies the constraints
/// enforced procedurally by <see cref="Services.CertificateManager"/> (VCS-043):
/// <list type="bullet">
///   <item>At most <see cref="MaxCount"/> entries (prevents SAN-flooding / resource exhaustion).</item>
///   <item>Each non-blank entry is at most <see cref="MaxDnsNameLength"/> characters (RFC 1035).</item>
///   <item>No wildcard entries (entries starting with <c>*</c>).</item>
/// </list>
/// </summary>
/// <remarks>
/// Mirroring the procedural checks here at the DTO layer means
/// <c>Guard.Against.InvalidModel</c> catches violations before any certificate work begins,
/// consistent with the defense-in-depth pattern used for other <c>VaultCertificateOptions</c> fields.
/// </remarks>
[AttributeUsage(AttributeTargets.Property | AttributeTargets.Field | AttributeTargets.Parameter, AllowMultiple = false)]
public sealed class AdditionalDnsNamesAttribute : ValidationAttribute
{
    /// <summary>Maximum number of additional DNS SAN entries permitted per certificate.</summary>
    public const int MaxCount = 10;

    /// <summary>Maximum length of a single DNS name in characters (RFC 1035).</summary>
    public const int MaxDnsNameLength = 253;

    /// <summary>
    /// Initializes a new instance of the <see cref="AdditionalDnsNamesAttribute"/> class.
    /// </summary>
    public AdditionalDnsNamesAttribute()
        : base($"AdditionalDnsNames must not contain more than {MaxCount} entries.")
    {
    }

    /// <inheritdoc/>
    protected override ValidationResult? IsValid(object? value, ValidationContext validationContext)
    {
        if (value is null)
        {
            return ValidationResult.Success;
        }

        if (value is not IList<string> dnsNames)
        {
            return new ValidationResult("AdditionalDnsNames must be a list of strings.");
        }

        if (dnsNames.Count > MaxCount)
        {
            return new ValidationResult(
                $"AdditionalDnsNames must not contain more than {MaxCount} entries.",
                [validationContext.MemberName!]);
        }

        foreach (var name in dnsNames)
        {
            if (string.IsNullOrWhiteSpace(name))
            {
                continue;
            }

            if (name.Length > MaxDnsNameLength)
            {
                return new ValidationResult(
                    $"Each DNS name in AdditionalDnsNames must not exceed {MaxDnsNameLength} characters.",
                    [validationContext.MemberName!]);
            }

            if (name.StartsWith('*'))
            {
                return new ValidationResult(
                    "Wildcard DNS names are not permitted in AdditionalDnsNames.",
                    [validationContext.MemberName!]);
            }
        }

        return ValidationResult.Success;
    }
}
