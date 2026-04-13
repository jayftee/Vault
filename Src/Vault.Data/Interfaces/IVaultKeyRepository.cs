// <copyright file="IVaultKeyRepository.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Data.Models;

namespace Vault.Data.Interfaces;

/// <summary>
/// Defines the contract for a repository that manages vault keys in the vault system.
/// </summary>
public interface IVaultKeyRepository
{
    /// <summary>
    /// Gets the active key for a vault.
    /// </summary>
    /// <param name="vaultId">The vault identifier.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The active <see cref="VaultKey"/>, or <see langword="null"/> when none exists.</returns>
    Task<VaultKey?> GetActiveKeyAsync(Guid vaultId, CancellationToken cancellationToken = default);

    /// <summary>
    /// Activates a key.
    /// </summary>
    /// <param name="vaultKeyId">The key identifier.</param>
    /// <param name="modifiedBy">The identity performing the update.</param>
    /// <param name="modifiedAt">The update timestamp (UTC).</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    Task ActivateKeyAsync(Guid vaultKeyId, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default);

    /// <summary>
    /// Deactivates a key.
    /// </summary>
    /// <param name="vaultKeyId">The key identifier.</param>
    /// <param name="modifiedBy">The identity performing the update.</param>
    /// <param name="modifiedAt">The update timestamp (UTC).</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    Task DeactivateKeyAsync(Guid vaultKeyId, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default);

    /// <summary>
    /// Creates a new vault key in the repository.
    /// </summary>
    /// <param name="key">The vault key to create.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    Task CreateAsync(VaultKey key, CancellationToken cancellationToken = default);

    /// <summary>
    /// Deletes inactive keys for a vault.
    /// </summary>
    /// <param name="vaultId">The vault identifier.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    Task DeleteInactiveByVaultIdAsync(Guid vaultId, CancellationToken cancellationToken = default);

    /// <summary>
    /// Deletes all keys for a vault.
    /// </summary>
    /// <param name="vaultId">The vault identifier.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    Task DeleteByVaultIdAsync(Guid vaultId, CancellationToken cancellationToken = default);
}
