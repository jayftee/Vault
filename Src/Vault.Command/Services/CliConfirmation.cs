// <copyright file="CliConfirmation.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Command.Services;

/// <summary>
/// Shared console confirmation helper used by destructive CLI operations.
/// </summary>
internal static class CliConfirmation
{
    /// <summary>
    /// Writes <paramref name="prompt"/> to stdout and returns <see langword="true"/>
    /// if the user responds with "yes" (case-insensitive).
    /// </summary>
    /// <param name="prompt">The confirmation prompt to display.</param>
    /// <returns><see langword="true"/> if the user confirmed; otherwise <see langword="false"/>.</returns>
    public static bool Confirm(string prompt)
    {
        Console.Write(prompt);
        var response = Console.ReadLine();
        return string.Equals(response?.Trim(), "yes", StringComparison.OrdinalIgnoreCase);
    }
}
