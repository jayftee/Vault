// <copyright file="RestoreSecretCommandHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Core.Contracts;
using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models;
using Vault.Core.Models.Cqrs;
using Vault.Data.Interfaces;

namespace Vault.Core.Services.Cqrs;

using CqrsRestoreSecretCommand = Vault.Core.Models.Cqrs.RestoreSecretCommand;

/// <summary>
/// Handles the <see cref="CqrsRestoreSecretCommand"/> by performing a single vault LEFT JOIN
/// soft-deleted-secret query, authorizing the caller against vault-level SIDs first, then
/// validating secret existence and restoring the secret via an OUTPUT-clause UPDATE.
/// </summary>
public sealed class RestoreSecretCommandHandler(
    ISecretRepository secretRepository,
    IAuthorizationService authorizationService,
    IClock clock) : ICommandHandler<CqrsRestoreSecretCommand, BusinessResult<RestoreSecretResponse>>
{
    /// <inheritdoc/>
    public async Task<BusinessResult<RestoreSecretResponse>> HandleAsync(CqrsRestoreSecretCommand command, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var ctx = await secretRepository.GetSecretMutateContextAsync(command.VaultName, command.SecretName, findDeleted: true, cancellationToken);
        if (ctx is null)
        {
            return BusinessResult<RestoreSecretResponse>.Failure("secret.not_found", "Not found", 404);
        }

        if (!authorizationService.CanManageSecret(command.Context, ctx.ContributorSid))
        {
            return BusinessResult<RestoreSecretResponse>.Failure("authorization.forbidden", "Forbidden", 403);
        }

        if (!ctx.SecretId.HasValue)
        {
            return BusinessResult<RestoreSecretResponse>.Failure("secret.not_found", "Not found", 404);
        }

        var modifiedBy = string.IsNullOrWhiteSpace(command.Context.CallerIdentity) ? "unknown" : command.Context.CallerIdentity;
        var result = await secretRepository.RestoreAndReturnAsync(ctx.SecretId.Value, modifiedBy, clock.UtcNow, cancellationToken);

        return BusinessResult<RestoreSecretResponse>.Success(new RestoreSecretResponse(result.SecretName, result.ModifiedAt));
    }
}
