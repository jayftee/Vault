// <copyright file="DeleteSecretHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Threading;
using Microsoft.Extensions.Logging;
using Vault.Core.Contracts;

namespace Vault.RestApi.Handlers;

/// <summary>
/// Handles soft-delete secret requests.
/// </summary>
public sealed class DeleteSecretHandler
{
    private readonly ILogger<DeleteSecretHandler> _logger;
    private readonly ISecretsService _secretsService;

    /// <summary>
    /// Initializes a new instance of the <see cref="DeleteSecretHandler"/> class.
    /// </summary>
    /// <param name="secretsService">The business service.</param>
    /// <param name="logger">The logger.</param>
    public DeleteSecretHandler(ISecretsService secretsService, ILogger<DeleteSecretHandler> logger)
    {
        _secretsService = secretsService;
        _logger = logger;
    }

    /// <summary>
    /// Handles delete-secret requests for a vault.
    /// </summary>
    /// <param name="httpContext">The HTTP context.</param>
    /// <param name="vaultName">The vault name.</param>
    /// <param name="name">The secret name.</param>
    /// <param name="ifMatch">The concurrency token from the <c>If-Match</c> header.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The HTTP result.</returns>
    public async Task<IResult> Handle(HttpContext httpContext, string vaultName, string name, string? ifMatch, CancellationToken cancellationToken)
    {
        _logger.LogInformation("DeleteSecret called for vault {VaultName} name {Name}", vaultName, name);
        if (string.IsNullOrEmpty(ifMatch))
        {
            return Results.BadRequest(new { error = "Invalid request", details = "If-Match header required" });
        }

        if (!ResultMapper.IsValidWeakEtag(ifMatch))
        {
            return Results.BadRequest(new { error = "Invalid request", details = "If-Match must be a weak ETag in the form W/\"<value>\"" });
        }

        var context = RequestContextMapper.FromHttpContext(httpContext);
        var result = await _secretsService.DeleteSecretAsync(vaultName, name, ifMatch, context, cancellationToken);
        if (!result.IsSuccess)
        {
            return ResultMapper.MapFailure(result.Error, result.Details, result.StatusCode, httpContext.Response.Headers["X-Correlation-ID"].ToString());
        }

        return Results.NoContent();
    }
}
