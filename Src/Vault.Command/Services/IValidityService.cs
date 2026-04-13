// <copyright file="IValidityService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Models;

namespace Vault.Command.Services;

/// <summary>
/// Defines the validity reporting operation.
/// </summary>
public interface IValidityService
{
    /// <summary>
    /// Executes validity reporting.
    /// </summary>
    /// <param name="dto">Typed validity DTO.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Exit code.</returns>
    Task<int> RunAsync(ValidityDto dto, CancellationToken cancellationToken);
}
