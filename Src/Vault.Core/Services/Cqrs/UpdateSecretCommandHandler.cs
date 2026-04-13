// <copyright file="UpdateSecretCommandHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Core.Contracts;
using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models;
using Vault.Core.Models.Cqrs;
using Vault.Data.Interfaces;

namespace Vault.Core.Services.Cqrs;

using CqrsUpdateSecretCommand = Vault.Core.Models.Cqrs.UpdateSecretCommand;

/// <summary>
/// Handles the <see cref="CqrsUpdateSecretCommand"/> by performing a single vault-key LEFT JOIN secret
/// query to retrieve authorization data, current ETag, and key material in one round trip,
/// then updating the secret and returning the new ETag from the OUTPUT clause.
/// </summary>
public sealed class UpdateSecretCommandHandler(
    ISecretRepository secretRepository,
    IAuthorizationService authorizationService,
    IReaderGroupResolver readerGroupResolver,
    ISecretCryptoService secretCryptoService,
    IConcurrencyService concurrencyService,
    IClock clock) : ICommandHandler<CqrsUpdateSecretCommand, BusinessResult<UpdateSecretResponse>>
{
    /// <inheritdoc/>
    public async Task<BusinessResult<UpdateSecretResponse>> HandleAsync(CqrsUpdateSecretCommand command, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var ctx = await secretRepository.GetSecretWriteContextAsync(command.VaultName, command.SecretName, cancellationToken);
        if (ctx is null)
        {
            return BusinessResult<UpdateSecretResponse>.Failure("vault.not_found", "Vault not found", 404);
        }

        if (!authorizationService.CanManageSecret(command.Context, ctx.ContributorSid))
        {
            return BusinessResult<UpdateSecretResponse>.Failure("authorization.forbidden", "Forbidden", 403);
        }

        if (!ctx.SecretId.HasValue)
        {
            return BusinessResult<UpdateSecretResponse>.Failure("secret.not_found", "Secret not found", 404);
        }

        if (!concurrencyService.IsMatch(command.IfMatchEtag, ctx.Version!))
        {
            return BusinessResult<UpdateSecretResponse>.Failure("concurrency.etag_mismatch", "Concurrency conflict", 409, "ETag mismatch");
        }

        var readerSid = ctx.ReaderSid!;
        if (command.ReaderGroup is not null)
        {
            var readerResolution = readerGroupResolver.Resolve(command.ReaderGroup);
            if (!readerResolution.IsSuccess)
            {
                return BusinessResult<UpdateSecretResponse>.Failure("reader_group.invalid", "Reader group is invalid", 400, readerResolution.Error);
            }

            readerSid = string.IsNullOrWhiteSpace(readerResolution.ReaderSid) ? ctx.ContributorSid : readerResolution.ReaderSid;
        }

        var ciphertext = ctx.Ciphertext!;
        var nonce = ctx.Nonce!;
        var encryptedDek = ctx.EncryptedDek!;

        if (command.Value is not null)
        {
            var encrypted = await secretCryptoService.EncryptAsync(command.Value, ctx.Thumbprint, ctx.BindingId, cancellationToken);
            ciphertext = encrypted.Ciphertext;
            nonce = encrypted.Nonce;
            encryptedDek = encrypted.EncryptedDek;
        }

        var modifiedBy = string.IsNullOrWhiteSpace(command.Context.CallerIdentity) ? "unknown" : command.Context.CallerIdentity;

        var writeResult = await secretRepository.UpdateAndReturnAsync(
            ctx.SecretId.Value,
            ciphertext,
            nonce,
            encryptedDek,
            readerSid,
            modifiedBy,
            clock.UtcNow,
            cancellationToken);

        var etag = concurrencyService.CreateWeakEtag(writeResult.Version);

        return BusinessResult<UpdateSecretResponse>.Success(
            new UpdateSecretResponse(writeResult.SecretName, writeResult.ModifiedAt, etag));
    }
}
