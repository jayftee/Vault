// <copyright file="IVaultDto.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Command.Models;

/// <summary>
/// Marker contract for CLI vault DTOs.
/// </summary>
public interface IVaultDto
{
    /// <summary>
    /// Gets the action key for routing to a handler.
    /// </summary>
    string Action { get; }
}
