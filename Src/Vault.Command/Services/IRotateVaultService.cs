// <copyright file="IRotateVaultService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Models;

namespace Vault.Command.Services;

/// <summary>
/// Defines the rotate-vault operation.
/// </summary>
public interface IRotateVaultService
{
    /// <summary>
    /// Executes rotate-vault operation.
    /// </summary>
    /// <param name="dto">Typed rotate DTO.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Exit code.</returns>
    Task<int> RunAsync(RotateVaultDto dto, CancellationToken cancellationToken);
}
