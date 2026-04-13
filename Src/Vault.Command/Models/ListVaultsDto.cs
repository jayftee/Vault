// <copyright file="ListVaultsDto.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Command.Models;

/// <summary>
/// List vaults DTO.
/// </summary>
public sealed record ListVaultsDto() : IVaultDto
{
    /// <inheritdoc/>
    public string Action => "list";
}
