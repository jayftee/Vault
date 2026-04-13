// <copyright file="UpdateVaultDto.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Command.Models;

/// <summary>
/// Update vault DTO.
/// </summary>
/// <param name="VaultName">Name of the vault to update (immutable lookup key).</param>
/// <param name="VaultUsage">New vault usage description, or <see langword="null"/> to leave unchanged.</param>
/// <param name="ContributorSid">New normalized contributor SID, or <see langword="null"/> to leave unchanged.</param>
/// <remarks>
/// At least one of <paramref name="VaultUsage"/> or <paramref name="ContributorSid"/> must be non-null.
/// <c>VaultName</c> cannot be changed; it is the key used by secrets, vault keys, and other operations.
/// </remarks>
public sealed record UpdateVaultDto(
    string VaultName,
    string? VaultUsage,
    string? ContributorSid) : IVaultDto
{
    /// <inheritdoc/>
    public string Action => "update";
}
