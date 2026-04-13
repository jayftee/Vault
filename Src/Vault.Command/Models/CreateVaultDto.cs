// <copyright file="CreateVaultDto.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Command.Models;

/// <summary>
/// Create vault DTO.
/// </summary>
/// <param name="VaultName">Vault name.</param>
/// <param name="VaultUsage">Vault usage description.</param>
/// <param name="OwnerSid">Owner group SID.</param>
/// <param name="ContributorSid">Contributor group SID.</param>
/// <param name="ExportPath">Optional filesystem path to export the certificate as a PFX file.</param>
public sealed record CreateVaultDto(
    string VaultName,
    string VaultUsage,
    string OwnerSid,
    string ContributorSid,
    string? ExportPath = null) : IVaultDto
{
    /// <inheritdoc/>
    public string Action => "create";
}
