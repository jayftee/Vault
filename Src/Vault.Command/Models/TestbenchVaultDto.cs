// <copyright file="TestbenchVaultDto.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Command.Models;

/// <summary>
/// Testbench vault DTO — creates a vault with a real installed certificate and seeds it with 100 encrypted secrets.
/// </summary>
/// <param name="VaultName">Vault name.</param>
/// <param name="OwnerSid">Owner group SID (normalised).</param>
/// <param name="ContributorSid">Contributor group SID (normalised).</param>
/// <param name="ReaderSid">Reader group SID (normalised).</param>
public sealed record TestbenchVaultDto(
    string VaultName,
    string OwnerSid,
    string ContributorSid,
    string ReaderSid) : IVaultDto
{
    /// <inheritdoc/>
    public string Action => "testbench";
}
