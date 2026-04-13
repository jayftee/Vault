// <copyright file="IDeleteVaultService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Models;

namespace Vault.Command.Services;

/// <summary>
/// Defines the delete-vault operation.
/// </summary>
public interface IDeleteVaultService
{
    /// <summary>
    /// Executes the delete-vault operation: permanently deletes all secrets, vault keys,
    /// and the vault record for the specified vault.
    /// </summary>
    /// <param name="dto">Typed delete DTO.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Exit code.</returns>
    Task<int> RunAsync(DeleteVaultDto dto, CancellationToken cancellationToken);
}
