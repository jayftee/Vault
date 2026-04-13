// <copyright file="ICommandDispatcher.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Models;

namespace Vault.Command.Services;

/// <summary>
/// Dispatches parsed CLI DTOs to action handlers.
/// </summary>
public interface ICommandDispatcher
{
    /// <summary>
    /// Dispatches a command to its handler.
    /// </summary>
    /// <param name="dto">The DTO to dispatch.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Exit code.</returns>
    Task<int> DispatchAsync(IVaultDto dto, CancellationToken cancellationToken);
}
