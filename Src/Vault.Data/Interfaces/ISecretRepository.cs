// <copyright file="ISecretRepository.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Data.Models;

namespace Vault.Data.Interfaces;

/// <summary>
/// Defines the contract for a repository that manages secrets in the vault system.
/// </summary>
public interface ISecretRepository
{
    // -------------------------------------------------------------------------
    // Consolidated single-query read methods (QC-001, QC-002, QC-003, QC-004,
    // QC-005, QC-006) — all join from the vault name down, avoiding the
    // multi-round-trip pattern used by the legacy methods below.
    // -------------------------------------------------------------------------

    /// <summary>
    /// Returns all active secret read contexts for a vault, joining Vault, active VaultKey,
    /// and non-deleted VaultSecret rows.
    /// Returns an empty list when the vault has no active secrets.
    /// </summary>
    /// <param name="vaultName">The human-readable vault name.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The list of active secret read contexts.</returns>
    Task<IReadOnlyList<SecretReadContext>> GetAllActiveReadContextsAsync(string vaultName, CancellationToken cancellationToken = default);

    /// <summary>
    /// Returns a <see cref="SecretReadContext"/> for a single active secret by vault name and
    /// secret name, joining Vault, Secret, and the active VaultKey in one query.
    /// Returns <see langword="null"/> when the vault, secret, or active key does not exist,
    /// or when either record is soft-deleted — all negative cases are opaque to the caller.
    /// </summary>
    /// <param name="vaultName">The human-readable vault name.</param>
    /// <param name="secretName">The secret name.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The read context, or <see langword="null"/>.</returns>
    Task<SecretReadContext?> GetSecretReadContextAsync(string vaultName, string secretName, CancellationToken cancellationToken = default);

    /// <summary>
    /// Returns a <see cref="SecretWriteContext"/> by vault name and secret name, joining the
    /// active Vault and VaultKey with a LEFT JOIN on Secret (filtered to active only).
    /// Returns <see langword="null"/> when the vault or its active key does not exist.
    /// When the secret does not exist or is soft-deleted, <see cref="SecretWriteContext.SecretId"/>
    /// will be <see langword="null"/>.
    /// </summary>
    /// <param name="vaultName">The human-readable vault name.</param>
    /// <param name="secretName">The secret name.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The write context, or <see langword="null"/>.</returns>
    Task<SecretWriteContext?> GetSecretWriteContextAsync(string vaultName, string secretName, CancellationToken cancellationToken = default);

    /// <summary>
    /// Returns a <see cref="SecretMutateContext"/> by vault name and secret name, joining Vault
    /// and Secret (no VaultKey — no encryption needed for delete or restore).
    /// Returns <see langword="null"/> when the vault does not exist or is soft-deleted.
    /// When the vault is found but the secret is absent, <see cref="SecretMutateContext.SecretId"/>
    /// will be <see langword="null"/> — callers must authorize against the vault SIDs before
    /// inspecting it.
    /// </summary>
    /// <param name="vaultName">The human-readable vault name.</param>
    /// <param name="secretName">The secret name.</param>
    /// <param name="findDeleted">
    /// When <see langword="true"/>, looks for a soft-deleted secret (restore path).
    /// When <see langword="false"/>, looks for an active secret (delete path).
    /// </param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The mutate context, or <see langword="null"/>.</returns>
    Task<SecretMutateContext?> GetSecretMutateContextAsync(string vaultName, string secretName, bool findDeleted, CancellationToken cancellationToken = default);

    /// <summary>
    /// Lists secrets for a vault by vault name, joining Vault and Secret directly.
    /// Filtering by <paramref name="showDeleted"/> and <paramref name="nameFilter"/> is pushed
    /// into SQL. Returns an empty list when no matching secrets exist (vault not found,
    /// vault is deleted, or vault has no visible secrets).
    /// </summary>
    /// <param name="vaultName">The human-readable vault name.</param>
    /// <param name="showDeleted">When <see langword="true"/>, includes soft-deleted secrets.</param>
    /// <param name="nameFilter">Optional substring filter applied to secret names.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The list of matching secret projections.</returns>
    Task<IReadOnlyList<SecretListProjection>> ListByVaultNameAsync(string vaultName, bool showDeleted, string? nameFilter, CancellationToken cancellationToken = default);

    /// <summary>
    /// Inserts a new secret and returns the server-generated fields via an OUTPUT clause,
    /// eliminating the post-insert re-fetch.
    /// </summary>
    /// <param name="secret">The secret to create.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The write result containing the server-generated version and timestamps.</returns>
    Task<SecretWriteResult> CreateAndReturnAsync(Secret secret, CancellationToken cancellationToken = default);

    /// <summary>
    /// Updates an existing secret's crypto material and reader SID, returning the
    /// server-generated fields via an OUTPUT clause.
    /// </summary>
    /// <param name="secretId">The secret identifier.</param>
    /// <param name="ciphertext">The new ciphertext.</param>
    /// <param name="nonce">The new nonce.</param>
    /// <param name="encryptedDek">The new encrypted DEK.</param>
    /// <param name="readerSid">The new reader SID.</param>
    /// <param name="modifiedBy">The identity performing the update.</param>
    /// <param name="modifiedAt">The modification timestamp.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The write result containing the server-generated version and timestamps.</returns>
    Task<SecretWriteResult> UpdateAndReturnAsync(
        Guid secretId,
        byte[] ciphertext,
        byte[] nonce,
        byte[] encryptedDek,
        string readerSid,
        string modifiedBy,
        DateTime modifiedAt,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Updates an existing secret's crypto material and reader SID only when the rowversion
    /// matches <paramref name="expectedVersion"/>. Returns <see langword="null"/> on mismatch.
    /// </summary>
    /// <param name="secretId">The secret identifier.</param>
    /// <param name="expectedVersion">The expected rowversion value from a prior read.</param>
    /// <param name="ciphertext">The new ciphertext.</param>
    /// <param name="nonce">The new nonce.</param>
    /// <param name="encryptedDek">The new encrypted DEK.</param>
    /// <param name="readerSid">The new reader SID.</param>
    /// <param name="modifiedBy">The identity performing the update.</param>
    /// <param name="modifiedAt">The modification timestamp.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The write result when updated; otherwise <see langword="null"/> on version mismatch.</returns>
    Task<SecretWriteResult?> UpdateAndReturnIfVersionMatchesAsync(
        Guid secretId,
        byte[] expectedVersion,
        byte[] ciphertext,
        byte[] nonce,
        byte[] encryptedDek,
        string readerSid,
        string modifiedBy,
        DateTime modifiedAt,
        CancellationToken cancellationToken = default)
        => throw new NotSupportedException();

    /// <summary>
    /// Restores a soft-deleted secret and returns the server-generated fields via an OUTPUT clause.
    /// </summary>
    /// <param name="secretId">The secret identifier.</param>
    /// <param name="modifiedBy">The identity performing the restore.</param>
    /// <param name="modifiedAt">The modification timestamp.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The write result containing the server-generated version and timestamps.</returns>
    Task<SecretWriteResult> RestoreAndReturnAsync(
        Guid secretId,
        string modifiedBy,
        DateTime modifiedAt,
        CancellationToken cancellationToken = default);

    // -------------------------------------------------------------------------
    // Legacy methods — retained for use by Vault.Command and data-seeding paths.
    // -------------------------------------------------------------------------

    /// <summary>
    /// Creates a new secret in the repository.
    /// </summary>
    /// <param name="secret">The secret to create.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    Task CreateAsync(Secret secret, CancellationToken cancellationToken = default);

    /// <summary>
    /// Soft deletes a secret by setting IsDeleted to true.
    /// </summary>
    /// <param name="secretId">The secret ID.</param>
    /// <param name="modifiedBy">Who modified.</param>
    /// <param name="modifiedAt">Modification timestamp.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    Task SoftDeleteAsync(Guid secretId, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default);

    /// <summary>
    /// Permanently deletes all soft-deleted secrets for a vault.
    /// </summary>
    /// <param name="vaultId">The vault identifier.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    Task DeleteSoftDeletedByVaultIdAsync(Guid vaultId, CancellationToken cancellationToken = default);

    /// <summary>
    /// Permanently deletes all secrets for a vault.
    /// </summary>
    /// <param name="vaultId">The vault identifier.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    Task DeleteByVaultIdAsync(Guid vaultId, CancellationToken cancellationToken = default);
}
