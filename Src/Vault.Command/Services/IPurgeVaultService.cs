// <copyright file="IPurgeVaultService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Models;

namespace Vault.Command.Services;

/// <summary>
/// Defines the purge-vault operation.
/// </summary>
public interface IPurgeVaultService
{
    /// <summary>
    /// Executes the purge-vault operation: permanently removes all soft-deleted secrets
    /// and inactive vault keys for the specified vault.
    /// </summary>
    /// <param name="dto">Typed purge DTO.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Exit code.</returns>
    Task<int> RunAsync(PurgeVaultDto dto, CancellationToken cancellationToken);
}
