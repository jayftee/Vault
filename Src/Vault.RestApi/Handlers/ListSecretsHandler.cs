// <copyright file="ListSecretsHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Vault.Core.Contracts;
using Vault.Core.Models;

namespace Vault.RestApi.Handlers;

/// <summary>
/// Handles list-secrets requests.
/// </summary>
public sealed class ListSecretsHandler
{
    private readonly ILogger<ListSecretsHandler> _logger;
    private readonly ISecretsService _secretsService;

    /// <summary>
    /// Initializes a new instance of the <see cref="ListSecretsHandler"/> class.
    /// </summary>
    /// <param name="secretsService">The business service.</param>
    /// <param name="logger">The logger.</param>
    public ListSecretsHandler(ISecretsService secretsService, ILogger<ListSecretsHandler> logger)
    {
        _secretsService = secretsService;
        _logger = logger;
    }

    /// <summary>
    /// Handles list-secrets requests for a vault.
    /// </summary>
    /// <param name="httpContext">The HTTP context.</param>
    /// <param name="vaultName">The vault name.</param>
    /// <param name="limit">The page size.</param>
    /// <param name="offset">The page offset.</param>
    /// <param name="nameFilter">Optional secret name filter.</param>
    /// <param name="showDeleted">Indicates whether deleted secrets are included.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The HTTP result.</returns>
    public async Task<IResult> Handle(
        HttpContext httpContext,
        string vaultName,
        int? limit,
        int? offset,
        string? nameFilter,
        bool? showDeleted,
        CancellationToken cancellationToken)
    {
        const int MaxLimit = 500;
        var normalizedLimit = Math.Min(limit.GetValueOrDefault(50), MaxLimit);
        var normalizedOffset = offset.GetValueOrDefault(0);
        var normalizedShowDeleted = showDeleted.GetValueOrDefault(false);

        if (normalizedLimit <= 0)
        {
            return Results.BadRequest(new { error = "Invalid request", details = "limit must be greater than 0" });
        }

        if (normalizedOffset < 0)
        {
            return Results.BadRequest(new { error = "Invalid request", details = "offset must be greater than or equal to 0" });
        }

        _logger.LogInformation("ListSecrets called for vault {VaultName}", vaultName);
        var request = new ListSecretsRequest(normalizedLimit, normalizedOffset, nameFilter, normalizedShowDeleted);
        var context = RequestContextMapper.FromHttpContext(httpContext);
        var result = await _secretsService.ListSecretsAsync(vaultName, request, context, cancellationToken);

        if (!result.IsSuccess)
        {
            return ResultMapper.MapFailure(result.Error, result.Details, result.StatusCode, httpContext.Response.Headers["X-Correlation-ID"].ToString());
        }

        var response = result.Value!;
        return Results.Ok(new
        {
            items = response.Items.Select(x => new
            {
                name = x.Name,
                createdAt = x.CreatedAt,
                lastUpdatedAt = x.LastUpdatedAt,
                isDeleted = x.IsDeleted,
            }),
            limit = response.Limit,
            offset = response.Offset,
            total = response.Total,
        });
    }
}
