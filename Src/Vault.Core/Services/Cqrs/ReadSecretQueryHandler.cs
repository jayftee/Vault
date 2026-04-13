// <copyright file="ReadSecretQueryHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Core.Contracts;
using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models;
using Vault.Core.Models.Cqrs;
using Vault.Data.Interfaces;

namespace Vault.Core.Services.Cqrs;

/// <summary>
/// Handles the <see cref="ReadSecretQuery"/> by performing a single vault+key INNER JOIN with a
/// LEFT JOIN on secret, authorizing the caller against vault-level SIDs first, then confirming
/// secret existence, and decrypting the secret value.
/// </summary>
public sealed class ReadSecretQueryHandler(
    ISecretRepository secretRepository,
    IAuthorizationService authorizationService,
    ISecretCryptoService secretCryptoService,
    IConcurrencyService concurrencyService) : IQueryHandler<ReadSecretQuery, BusinessResult<SecretDisposableResponse>>
{
    /// <inheritdoc/>
    public async Task<BusinessResult<SecretDisposableResponse>> HandleAsync(ReadSecretQuery query, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var ctx = await secretRepository.GetSecretReadContextAsync(query.VaultName, query.SecretName, cancellationToken);
        if (ctx is null)
        {
            return BusinessResult<SecretDisposableResponse>.Failure("secret.not_found", "Not found", 404);
        }

        // Authorize against vault-level SIDs (always present when ctx is non-null).
        // ReaderSid is null when the secret row is absent — CanReadSecret handles null safely
        // and returns false, closing the existence oracle for unauthorized callers.
        var canRead = authorizationService.CanReadSecret(query.Context, ctx.ContributorSid, ctx.ReaderSid);
        if (!canRead)
        {
            return BusinessResult<SecretDisposableResponse>.Failure("authorization.forbidden", "Forbidden", 403);
        }

        if (!ctx.SecretId.HasValue)
        {
            return BusinessResult<SecretDisposableResponse>.Failure("secret.not_found", "Not found", 404);
        }

        // Ownership of plaintext is transferred to SecretDisposableResponse — do NOT `using` here.
        // ConsumeBytes will be called exactly once by SecretJsonResult.ExecuteAsync as bytes are
        // written directly to the HTTP response pipe, with no CLR string materialised at any point.
        var plaintext = await secretCryptoService.DecryptAsync(
            ctx.Thumbprint,
            ctx.BindingId,
            ctx.EncryptedDek!,
            ctx.Nonce!,
            ctx.Ciphertext!,
            cancellationToken);

        var etag = concurrencyService.CreateWeakEtag(ctx.Version!);

        return BusinessResult<SecretDisposableResponse>.Success(
            new SecretDisposableResponse(ctx.SecretName!, plaintext, ctx.CreatedAt!.Value, ctx.ModifiedAt!.Value, etag));
    }
}
