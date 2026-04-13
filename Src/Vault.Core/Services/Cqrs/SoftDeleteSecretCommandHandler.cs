// <copyright file="SoftDeleteSecretCommandHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Core.Contracts;
using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models;
using Vault.Core.Models.Cqrs;
using Vault.Data.Interfaces;

namespace Vault.Core.Services.Cqrs;

using CqrsSoftDeleteSecretCommand = Vault.Core.Models.Cqrs.SoftDeleteSecretCommand;

/// <summary>
/// Handles the <see cref="CqrsSoftDeleteSecretCommand"/> by performing a single vault LEFT JOIN
/// active-secret query, authorizing the caller against vault-level SIDs first, then validating
/// secret existence, ETag, and soft-deleting the secret.
/// No vault-key join is needed because soft-delete involves no encryption.
/// </summary>
public sealed class SoftDeleteSecretCommandHandler(
    ISecretRepository secretRepository,
    IAuthorizationService authorizationService,
    IConcurrencyService concurrencyService,
    IClock clock) : ICommandHandler<CqrsSoftDeleteSecretCommand, BusinessResult<bool>>
{
    /// <inheritdoc/>
    public async Task<BusinessResult<bool>> HandleAsync(CqrsSoftDeleteSecretCommand command, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var ctx = await secretRepository.GetSecretMutateContextAsync(command.VaultName, command.SecretName, findDeleted: false, cancellationToken);
        if (ctx is null)
        {
            return BusinessResult<bool>.Failure("secret.not_found", "Not found", 404);
        }

        if (!authorizationService.CanManageSecret(command.Context, ctx.ContributorSid))
        {
            return BusinessResult<bool>.Failure("authorization.forbidden", "Forbidden", 403);
        }

        if (!ctx.SecretId.HasValue)
        {
            return BusinessResult<bool>.Failure("secret.not_found", "Not found", 404);
        }

        if (!concurrencyService.IsMatch(command.IfMatchEtag, ctx.Version!))
        {
            return BusinessResult<bool>.Failure("concurrency.etag_mismatch", "Concurrency conflict", 409, "ETag mismatch");
        }

        var modifiedBy = string.IsNullOrWhiteSpace(command.Context.CallerIdentity) ? "unknown" : command.Context.CallerIdentity;
        await secretRepository.SoftDeleteAsync(ctx.SecretId.Value, modifiedBy, clock.UtcNow, cancellationToken);

        return BusinessResult<bool>.Success(true);
    }
}
