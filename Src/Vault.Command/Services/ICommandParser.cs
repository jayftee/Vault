// <copyright file="ICommandParser.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Models;

namespace Vault.Command.Services;

/// <summary>
/// Parses action + CLI arguments into typed vault DTOs.
/// </summary>
public interface ICommandParser
{
    /// <summary>
    /// Parses input into a typed command.
    /// </summary>
    /// <param name="action">Action key.</param>
    /// <param name="arguments">Action arguments.</param>
    /// <param name="dto">Parsed DTO, when successful.</param>
    /// <param name="error">Validation error, when parsing fails.</param>
    /// <returns>True when parsing succeeded; otherwise false.</returns>
    bool TryParse(string action, IReadOnlyList<string> arguments, out IVaultDto? dto, out string? error);
}
