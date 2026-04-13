// <copyright file="ICreateVaultService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Models;

namespace Vault.Command.Services;

/// <summary>
/// Defines the create-vault operation.
/// </summary>
public interface ICreateVaultService
{
    /// <summary>
    /// Executes create-vault operation.
    /// </summary>
    /// <param name="dto">Typed create DTO.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Exit code.</returns>
    Task<int> RunAsync(CreateVaultDto dto, CancellationToken cancellationToken);
}
