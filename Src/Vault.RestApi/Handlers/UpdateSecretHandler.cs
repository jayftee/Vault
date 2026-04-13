// <copyright file="UpdateSecretHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Threading;
using Microsoft.Extensions.Logging;
using Vault.Core.Contracts;
using Vault.Core.Models;
using Vault.RestApi.Dto;

namespace Vault.RestApi.Handlers;

/// <summary>
/// Handles update or rotate-secret requests.
/// </summary>
public sealed class UpdateSecretHandler
{
    private readonly ILogger<UpdateSecretHandler> _logger;
    private readonly ISecretsService _secretsService;

    /// <summary>
    /// Initializes a new instance of the <see cref="UpdateSecretHandler"/> class.
    /// </summary>
    /// <param name="secretsService">The business service.</param>
    /// <param name="logger">The logger.</param>
    public UpdateSecretHandler(ISecretsService secretsService, ILogger<UpdateSecretHandler> logger)
    {
        _secretsService = secretsService;
        _logger = logger;
    }

    /// <summary>
    /// Handles update-secret requests for a vault.
    /// </summary>
    /// <param name="httpContext">The HTTP context.</param>
    /// <param name="vaultName">The vault name.</param>
    /// <param name="name">The secret name.</param>
    /// <param name="request">The update request body.</param>
    /// <param name="ifMatch">The concurrency token from the <c>If-Match</c> header.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The HTTP result.</returns>
    public async Task<IResult> Handle(HttpContext httpContext, string vaultName, string name, UpdateSecretRequest request, string? ifMatch, CancellationToken cancellationToken)
    {
        _logger.LogInformation("UpdateSecret called for vault {VaultName} name {Name}", vaultName, name);
        if (string.IsNullOrEmpty(ifMatch))
        {
            return Results.BadRequest(new { error = "Invalid request", details = "If-Match header required" });
        }

        if (!ResultMapper.IsValidWeakEtag(ifMatch))
        {
            return Results.BadRequest(new { error = "Invalid request", details = "If-Match must be a weak ETag in the form W/\"<value>\"" });
        }

        if (request.Value is not null && request.Value.Length > SecretConstants.MaxSecretValueLength)
        {
            return Results.BadRequest(new { error = "Invalid request", details = $"Secret value must not exceed {SecretConstants.MaxSecretValueLength:N0} characters." });
        }

        if (request.Value is null && request.ReaderGroup is null)
        {
            return Results.BadRequest(new { error = "Invalid request", details = "at least one of value or readerGroup must be supplied" });
        }

        var command = new Vault.Core.Models.UpdateSecretCommand(request.Value, request.ReaderGroup);
        var context = RequestContextMapper.FromHttpContext(httpContext);
        var result = await _secretsService.UpdateSecretAsync(vaultName, name, command, ifMatch, context, cancellationToken);
        if (!result.IsSuccess)
        {
            return ResultMapper.MapFailure(result.Error, result.Details, result.StatusCode, httpContext.Response.Headers["X-Correlation-ID"].ToString());
        }

        var response = result.Value!;
        httpContext.Response.Headers.ETag = response.ETag;

        return Results.Ok(new { name = response.Name, lastUpdatedAt = response.LastUpdatedAt });
    }
}
