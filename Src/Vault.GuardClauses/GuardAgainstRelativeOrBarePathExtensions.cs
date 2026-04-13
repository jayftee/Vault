// <copyright file="GuardAgainstRelativeOrBarePathExtensions.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

using System;
using System.IO;
using System.Linq;

namespace Vault.GuardClauses;

/// <summary>
/// Guard clause extensions for validating that a file path is absolute and contains no traversal sequences.
/// </summary>
public static partial class GuardClauseExtensions
{
    /// <summary>
    /// Throws an <see cref="ArgumentNullException"/> if <paramref name="input"/> is null, or an
    /// <see cref="ArgumentException"/> if it is whitespace, not a fully-qualified absolute path,
    /// or contains <c>..</c> directory traversal segments.
    /// </summary>
    /// <remarks>
    /// VH-015: Relative paths and bare filenames are rejected because they resolve against the
    /// process current working directory, which is an attacker-controllable ambient value. Requiring
    /// an absolute path removes CWD from the trust surface entirely. Paths containing <c>..</c>
    /// are also rejected even when absolute (e.g. <c>C:\exports\..\Windows\cert.pfx</c>) because
    /// they can be used to escape an intended directory.
    /// </remarks>
    /// <param name="guardClause">The guard clause entry point.</param>
    /// <param name="input">The file path to validate.</param>
    /// <param name="parameterName">The name of the parameter being validated.</param>
    /// <param name="message">Optional custom error message used when validation fails.</param>
    /// <returns><paramref name="input"/> if it is a valid absolute path with no traversal segments.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="input"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="input"/> is whitespace, not fully qualified, or contains <c>..</c> segments.
    /// </exception>
    public static string RelativeOrBarePath(
        this IGuardClause guardClause,
        string input,
        string parameterName,
        string? message = null)
    {
        Guard.Against.NullOrWhiteSpace(input, parameterName);

        if (!Path.IsPathFullyQualified(input))
        {
            throw new ArgumentException(
                message ?? $"Parameter '{parameterName}' must be an absolute path with no traversal sequences — relative paths and bare filenames are not permitted.",
                parameterName);
        }

        var segments = input.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (segments.Any(s => s == ".."))
        {
            throw new ArgumentException(
                message ?? $"Parameter '{parameterName}' must not contain path traversal sequences ('..').",
                parameterName);
        }

        return input;
    }
}
