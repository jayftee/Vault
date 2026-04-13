// <copyright file="IListVaultsService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Models;

namespace Vault.Command.Services;

/// <summary>
/// Defines the list-vaults operation.
/// </summary>
public interface IListVaultsService
{
    /// <summary>
    /// Executes list-vaults operation.
    /// </summary>
    /// <param name="dto">Typed list DTO.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Exit code.</returns>
    Task<int> RunAsync(ListVaultsDto dto, CancellationToken cancellationToken);
}
