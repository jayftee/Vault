// <copyright file="PurgeVaultDto.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Command.Models;

/// <summary>
/// Purge vault data DTO.
/// </summary>
/// <param name="VaultName">The name of the vault to purge.</param>
public sealed record PurgeVaultDto(string VaultName) : IVaultDto
{
    /// <inheritdoc/>
    public string Action => "purge";
}
