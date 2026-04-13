// <copyright file="CreateSecretCommandHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Core.Contracts;
using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models;
using Vault.Core.Models.Cqrs;
using Vault.Data.Interfaces;

namespace Vault.Core.Services.Cqrs;

using CqrsCreateSecretCommand = Vault.Core.Models.Cqrs.CreateSecretCommand;

/// <summary>
/// Handles the <see cref="CqrsCreateSecretCommand"/> by performing a single vault-key LEFT JOIN secret
/// query to gather vault authorization data, check name availability, and retrieve encryption key
/// material — all in one round trip — before inserting the new secret.
/// </summary>
public sealed class CreateSecretCommandHandler(
    ISecretRepository secretRepository,
    IAuthorizationService authorizationService,
    IReaderGroupResolver readerGroupResolver,
    ISecretCryptoService secretCryptoService,
    IConcurrencyService concurrencyService,
    IClock clock) : ICommandHandler<CqrsCreateSecretCommand, BusinessResult<CreateSecretResponse>>
{
    /// <inheritdoc/>
    public async Task<BusinessResult<CreateSecretResponse>> HandleAsync(CqrsCreateSecretCommand command, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var ctx = await secretRepository.GetSecretWriteContextAsync(command.VaultName, command.Name, cancellationToken);
        if (ctx is null)
        {
            return BusinessResult<CreateSecretResponse>.Failure("vault.not_found", "Vault not found", 404);
        }

        if (ctx.SecretId.HasValue)
        {
            return BusinessResult<CreateSecretResponse>.Failure("secret.duplicate", "Conflict", 409, "duplicate secret name in the same vault");
        }

        if (!authorizationService.CanManageSecret(command.Context, ctx.ContributorSid))
        {
            return BusinessResult<CreateSecretResponse>.Failure("authorization.forbidden", "Forbidden", 403);
        }

        var readerResolution = readerGroupResolver.Resolve(command.ReaderGroup);
        if (!readerResolution.IsSuccess)
        {
            return BusinessResult<CreateSecretResponse>.Failure("reader_group.invalid", "Reader group is invalid", 400, readerResolution.Error);
        }

        var encrypted = await secretCryptoService.EncryptAsync(command.Value, ctx.Thumbprint, ctx.BindingId, cancellationToken);

        var now = clock.UtcNow;
        var createdBy = string.IsNullOrWhiteSpace(command.Context.CallerIdentity) ? "unknown" : command.Context.CallerIdentity;
        var readerSid = string.IsNullOrWhiteSpace(readerResolution.ReaderSid) ? ctx.ContributorSid : readerResolution.ReaderSid;

        var secret = new Vault.Data.Models.Secret(
            SecretId: Guid.NewGuid(),
            VaultId: ctx.VaultId,
            SecretName: command.Name,
            SecretUsage: null,
            Ciphertext: encrypted.Ciphertext,
            Nonce: encrypted.Nonce,
            EncryptedDek: encrypted.EncryptedDek,
            ReaderSid: readerSid,
            IsDeleted: false,
            Version: [],
            CreatedBy: createdBy,
            CreatedAt: now,
            ModifiedBy: createdBy,
            ModifiedAt: now);

        var writeResult = await secretRepository.CreateAndReturnAsync(secret, cancellationToken);
        var etag = concurrencyService.CreateWeakEtag(writeResult.Version);

        return BusinessResult<CreateSecretResponse>.Success(
            new CreateSecretResponse(writeResult.SecretName, writeResult.CreatedAt, writeResult.ModifiedAt, etag));
    }
}
