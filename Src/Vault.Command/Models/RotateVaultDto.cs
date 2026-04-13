// <copyright file="RotateVaultDto.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Command.Models;

/// <summary>
/// Rotate vault encryption key DTO.
/// </summary>
/// <param name="VaultName">The name of the vault to rotate.</param>
/// <param name="ExportPath">Optional PFX export output path.</param>
public sealed record RotateVaultDto(
    string VaultName,
    string? ExportPath = null) : IVaultDto
{
    /// <inheritdoc/>
    public string Action => "rotate";
}
