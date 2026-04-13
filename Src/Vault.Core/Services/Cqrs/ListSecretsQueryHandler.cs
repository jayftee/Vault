// <copyright file="ListSecretsQueryHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Core.Contracts;
using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models;
using Vault.Core.Models.Cqrs;
using Vault.Data.Interfaces;
using Vault.Data.Models;

namespace Vault.Core.Services.Cqrs;

/// <summary>
/// Handles the <see cref="ListSecretsQuery"/> by performing a single vault-secret join,
/// applying per-row authorization, and paginating the results.
/// </summary>
public sealed class ListSecretsQueryHandler(
    ISecretRepository secretRepository,
    IAuthorizationService authorizationService) : IQueryHandler<ListSecretsQuery, BusinessResult<ListSecretsResponse>>
{
    /// <inheritdoc/>
    public async Task<BusinessResult<ListSecretsResponse>> HandleAsync(ListSecretsQuery query, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var rows = await secretRepository.ListByVaultNameAsync(query.VaultName, query.ShowDeleted, query.NameFilter, cancellationToken);

        if (rows.Count == 0)
        {
            return BusinessResult<ListSecretsResponse>.Success(
                new ListSecretsResponse([], query.Limit, query.Offset, 0));
        }

        var authorized = FilterByAuthorization(rows, query.Context);

        if (authorized.Count == 0)
        {
            return BusinessResult<ListSecretsResponse>.Failure("authorization.forbidden", "Forbidden", 403);
        }

        var total = authorized.Count;

        var items = authorized
            .OrderBy(r => r.CreatedAt)
            .ThenBy(r => r.SecretName, StringComparer.OrdinalIgnoreCase)
            .Skip(query.Offset)
            .Take(query.Limit)
            .Select(r => new SecretListItem(r.SecretName, r.CreatedAt, r.ModifiedAt, r.IsDeleted))
            .ToList();

        return BusinessResult<ListSecretsResponse>.Success(
            new ListSecretsResponse(items, query.Limit, query.Offset, total));
    }

    private IReadOnlyList<SecretListProjection> FilterByAuthorization(
        IReadOnlyList<SecretListProjection> rows,
        RequestContext context)
    {
        var first = rows[0];

        var isContributor = authorizationService.CanManageSecret(context, first.ContributorSid);
        if (isContributor)
        {
            return rows;
        }

        return rows
            .Where(r => authorizationService.CanReadSecret(context, r.ContributorSid, r.ReaderSid))
            .ToList();
    }
}
