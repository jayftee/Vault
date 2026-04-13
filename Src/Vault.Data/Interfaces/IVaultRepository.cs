// <copyright file="IVaultRepository.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Data.Models;

namespace Vault.Data.Interfaces;

/// <summary>
/// Defines the contract for a repository that manages vaults in the vault system.
/// </summary>
public interface IVaultRepository
{
    /// <summary>
    /// Creates a new vault in the repository.
    /// </summary>
    /// <param name="vault">The vault to create.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    Task CreateAsync(Vault.Data.Models.Vault vault, CancellationToken cancellationToken = default);

    /// <summary>
    /// Gets a vault by its name, assuming vault names are unique within the system.
    /// </summary>
    /// <param name="vaultName">The name of the vault.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The vault if found; otherwise, null.</returns>
    Task<Vault.Data.Models.Vault?> GetByNameAsync(string vaultName, CancellationToken cancellationToken = default);

    /// <summary>
    /// Lists vaults.
    /// </summary>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>Vault rows.</returns>
    Task<IReadOnlyList<Vault.Data.Models.Vault>> ListAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Updates mutable vault fields.
    /// </summary>
    /// <param name="vault">Vault payload containing updated values.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    Task UpdateAsync(Vault.Data.Models.Vault vault, CancellationToken cancellationToken = default);

    /// <summary>
    /// Permanently deletes a vault row.
    /// </summary>
    /// <param name="vaultId">The vault identifier.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    Task DeleteByIdAsync(Guid vaultId, CancellationToken cancellationToken = default);
}
