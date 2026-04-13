// <copyright file="ExceptionFilters.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Crypto.Security;

/// <summary>
/// Provides a centralised predicate for exception-filter clauses so that
/// every <c>catch (Exception ex) when (…)</c> in the codebase uses the same
/// set of fatal-exception types (RC-007).
/// </summary>
internal static class ExceptionFilters
{
    /// <summary>
    /// Returns <see langword="true"/> when the exception is one that must never
    /// be swallowed: <see cref="OutOfMemoryException"/>,
    /// <see cref="AccessViolationException"/>, or <see cref="StackOverflowException"/>.
    /// </summary>
    /// <param name="ex">The exception to classify.</param>
    /// <returns><see langword="true"/> if the exception is fatal and must propagate.</returns>
    public static bool IsFatal(Exception ex) =>
        ex is OutOfMemoryException or AccessViolationException or StackOverflowException;
}
