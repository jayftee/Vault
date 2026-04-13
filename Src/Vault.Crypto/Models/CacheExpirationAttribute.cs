// <copyright file="CacheExpirationAttribute.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

using System.ComponentModel.DataAnnotations;

namespace Vault.Crypto.Models;

/// <summary>
/// Validates that a <see cref="TimeSpan"/> cache-expiration value falls within the
/// permissible range for <see cref="Services.CryptoService"/>: at least 1 minute and
/// no more than 24 hours (VCS-041).
/// </summary>
/// <remarks>
/// <c>[Range]</c> cannot target <see cref="TimeSpan"/> directly, so this attribute
/// encodes the same bounds that the <see cref="Services.CryptoService"/> constructor
/// enforces procedurally, giving defense-in-depth validation at the DTO layer.
/// </remarks>
[AttributeUsage(AttributeTargets.Property | AttributeTargets.Field | AttributeTargets.Parameter, AllowMultiple = false)]
public sealed class CacheExpirationAttribute : ValidationAttribute
{
    /// <summary>Minimum permitted cache expiration (inclusive).</summary>
    public static readonly TimeSpan Minimum = TimeSpan.FromMinutes(1);

    /// <summary>Maximum permitted cache expiration (inclusive).</summary>
    public static readonly TimeSpan Maximum = TimeSpan.FromHours(24);

    /// <summary>
    /// Initializes a new instance of the <see cref="CacheExpirationAttribute"/> class.
    /// </summary>
    public CacheExpirationAttribute()
        : base("CacheExpiration must be between 1 minute and 24 hours.")
    {
    }

    /// <inheritdoc/>
    public override bool IsValid(object? value)
    {
        if (value is not TimeSpan expiration)
        {
            return false;
        }

        return expiration >= Minimum && expiration <= Maximum;
    }

    /// <inheritdoc/>
    public override string FormatErrorMessage(string name)
    {
        return $"{name} must be between {Minimum.TotalMinutes} minute(s) and {Maximum.TotalHours} hour(s).";
    }
}
