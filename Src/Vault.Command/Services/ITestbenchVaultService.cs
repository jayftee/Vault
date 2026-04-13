// <copyright file="ITestbenchVaultService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Models;

namespace Vault.Command.Services;

/// <summary>
/// Creates a vault with a real installed certificate and seeds it with benchmark secrets.
/// </summary>
public interface ITestbenchVaultService
{
    /// <summary>
    /// Runs the testbench vault setup operation.
    /// </summary>
    /// <param name="dto">The validated testbench parameters.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>An exit code.</returns>
    Task<int> RunAsync(TestbenchVaultDto dto, CancellationToken cancellationToken);
}
