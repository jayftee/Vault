// <copyright file="IUpdateVaultService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Models;

namespace Vault.Command.Services;

/// <summary>
/// Defines the update-vault operation.
/// </summary>
public interface IUpdateVaultService
{
    /// <summary>
    /// Executes update-vault operation.
    /// </summary>
    /// <param name="dto">Typed update DTO.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Exit code.</returns>
    Task<int> RunAsync(UpdateVaultDto dto, CancellationToken cancellationToken);
}
