// <copyright file="GuardAgainstInvalidOidExtensions.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

using System;
using System.Linq;

namespace Vault.GuardClauses;

/// <summary>
/// Guard clause extensions for validating ASN.1 dotted-numeric OID strings.
/// </summary>
public static partial class GuardClauseExtensions
{
    /// <summary>
    /// Throws an <see cref="ArgumentNullException"/> if <paramref name="input"/> is null, or an
    /// <see cref="ArgumentException"/> if it is whitespace or not a valid ASN.1 dotted-numeric OID.
    /// </summary>
    /// <remarks>
    /// VH-008: A bare <c>NullOrWhiteSpace</c> check is insufficient for OID parameters — a
    /// misconfigured OID (e.g. a common EKU string such as "TLS Server Auth" or a descriptive
    /// name instead of a dotted-numeric value) would silently be accepted and could allow
    /// non-Vault certificates to satisfy an OID match. This guard enforces the full ASN.1
    /// dotted-numeric format before the string is used as a certificate OID.
    /// </remarks>
    /// <param name="guardClause">The guard clause entry point.</param>
    /// <param name="input">The OID string to validate.</param>
    /// <param name="parameterName">The name of the parameter being validated.</param>
    /// <param name="message">Optional custom error message used when the format check fails.</param>
    /// <returns><paramref name="input"/> if it is a valid dotted-numeric OID string.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="input"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="input"/> is whitespace or not a valid dotted-numeric OID.</exception>
    public static string InvalidOid(
        this IGuardClause guardClause,
        string input,
        string parameterName,
        string? message = null)
    {
        Guard.Against.NullOrWhiteSpace(input, parameterName);

        if (!IsValidOidFormat(input))
        {
            throw new ArgumentException(
                message ?? $"Input {parameterName} must be a valid dotted numeric OID (e.g., '1.3.6.1.4.1').",
                parameterName);
        }

        return input;
    }

    /// <summary>
    /// Returns <see langword="true"/> if <paramref name="value"/> is a well-formed ASN.1 dotted-numeric OID.
    /// </summary>
    /// <remarks>
    /// Rules enforced:
    /// <list type="bullet">
    ///   <item>At least two numeric arcs separated by dots — no empty arcs.</item>
    ///   <item>All arcs contain only ASCII digits (0–9); no signs, spaces, or hex digits.</item>
    ///   <item>First arc is 0, 1, or 2.</item>
    ///   <item>If first arc is 0 or 1, second arc must be 0–39 (ASN.1 BER/DER constraint).</item>
    /// </list>
    /// </remarks>
    /// <param name="value">The string to validate.</param>
    /// <returns><see langword="true"/> if the string is a valid OID; otherwise <see langword="false"/>.</returns>
    internal static bool IsValidOidFormat(string value)
    {
        var parts = value.Split('.', StringSplitOptions.None);

        // Must have at least two arcs; no empty arcs (catches leading/trailing/double dots).
        if (parts.Length < 2 || parts.Any(p => string.IsNullOrEmpty(p)))
        {
            return false;
        }

        // All arcs must be non-negative integers expressed as ASCII digits only.
        if (parts.Any(p => p.Any(c => c < '0' || c > '9')))
        {
            return false;
        }

        if (!int.TryParse(parts[0], out int firstArc) || firstArc < 0 || firstArc > 2)
        {
            return false;
        }

        if (!int.TryParse(parts[1], out int secondArc) || secondArc < 0)
        {
            return false;
        }

        // ASN.1 rule: if first arc is 0 or 1, second arc must be <= 39.
        if ((firstArc == 0 || firstArc == 1) && secondArc > 39)
        {
            return false;
        }

        return true;
    }
}
