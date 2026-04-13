// <copyright file="IVaultCommandHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Models;

namespace Vault.Command.Services;

/// <summary>
/// Defines a handler for a specific vault action.
/// </summary>
public interface IVaultCommandHandler
{
    /// <summary>
    /// Gets the action name handled by this handler.
    /// </summary>
    string ActionName { get; }

    /// <summary>
    /// Executes the DTO.
    /// </summary>
    /// <param name="dto">The parsed DTO.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Exit code.</returns>
    Task<int> HandleAsync(IVaultDto dto, CancellationToken cancellationToken);
}
