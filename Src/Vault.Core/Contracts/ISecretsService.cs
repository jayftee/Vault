// <copyright file="ISecretsService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Core.Models;

namespace Vault.Core.Contracts;

/// <summary>
/// Defines secret-related business operations.
/// </summary>
public interface ISecretsService
{
    /// <summary>
    /// Lists secrets for a vault.
    /// </summary>
    /// <param name="vaultName">The vault name (human-readable identifier, not the internal GUID).</param>
    /// <param name="request">The list request parameters.</param>
    /// <param name="context">The request context.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The operation result.</returns>
    Task<BusinessResult<ListSecretsResponse>> ListSecretsAsync(string vaultName, ListSecretsRequest request, RequestContext context, CancellationToken cancellationToken = default);

    /// <summary>
    /// Gets a secret value by name.
    /// </summary>
    /// <param name="vaultName">The vault name (human-readable identifier, not the internal GUID).</param>
    /// <param name="name">The secret name.</param>
    /// <param name="context">The request context.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The operation result.</returns>
    Task<BusinessResult<SecretDisposableResponse>> GetSecretAsync(string vaultName, string name, RequestContext context, CancellationToken cancellationToken = default);

    /// <summary>
    /// Creates a new secret.
    /// </summary>
    /// <param name="vaultName">The vault name (human-readable identifier, not the internal GUID).</param>
    /// <param name="command">The create command.</param>
    /// <param name="context">The request context.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The operation result.</returns>
    Task<BusinessResult<CreateSecretResponse>> CreateSecretAsync(string vaultName, CreateSecretCommand command, RequestContext context, CancellationToken cancellationToken = default);

    /// <summary>
    /// Updates an existing secret.
    /// </summary>
    /// <param name="vaultName">The vault name (human-readable identifier, not the internal GUID).</param>
    /// <param name="name">The secret name.</param>
    /// <param name="command">The update command.</param>
    /// <param name="ifMatch">The concurrency token.</param>
    /// <param name="context">The request context.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The operation result.</returns>
    Task<BusinessResult<UpdateSecretResponse>> UpdateSecretAsync(string vaultName, string name, UpdateSecretCommand command, string ifMatch, RequestContext context, CancellationToken cancellationToken = default);

    /// <summary>
    /// Soft-deletes a secret.
    /// </summary>
    /// <param name="vaultName">The vault name (human-readable identifier, not the internal GUID).</param>
    /// <param name="name">The secret name.</param>
    /// <param name="ifMatch">The concurrency token.</param>
    /// <param name="context">The request context.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The operation result.</returns>
    Task<BusinessResult<bool>> DeleteSecretAsync(string vaultName, string name, string ifMatch, RequestContext context, CancellationToken cancellationToken = default);

    /// <summary>
    /// Restores a soft-deleted secret.
    /// </summary>
    /// <param name="vaultName">The vault name (human-readable identifier, not the internal GUID).</param>
    /// <param name="name">The secret name.</param>
    /// <param name="context">The request context.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The operation result.</returns>
    Task<BusinessResult<RestoreSecretResponse>> RestoreSecretAsync(string vaultName, string name, RequestContext context, CancellationToken cancellationToken = default);
}