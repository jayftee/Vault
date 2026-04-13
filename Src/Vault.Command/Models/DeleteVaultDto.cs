// <copyright file="DeleteVaultDto.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Command.Models;

/// <summary>
/// Delete vault DTO.
/// </summary>
/// <param name="VaultName">The name of the vault to delete.</param>
public sealed record DeleteVaultDto(string VaultName) : IVaultDto
{
    /// <inheritdoc/>
    public string Action => "delete";
}
