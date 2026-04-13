// <copyright file="CreateSecretHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Threading;
using Microsoft.Extensions.Logging;
using Vault.Core.Contracts;
using Vault.Core.Models;
using Vault.RestApi.Dto;

namespace Vault.RestApi.Handlers;

/// <summary>
/// Handles create-secret requests.
/// </summary>
public sealed class CreateSecretHandler
{
    private readonly ILogger<CreateSecretHandler> _logger;
    private readonly ISecretsService _secretsService;

    /// <summary>
    /// Initializes a new instance of the <see cref="CreateSecretHandler"/> class.
    /// </summary>
    /// <param name="secretsService">The business service.</param>
    /// <param name="logger">The logger.</param>
    public CreateSecretHandler(ISecretsService secretsService, ILogger<CreateSecretHandler> logger)
    {
        _secretsService = secretsService;
        _logger = logger;
    }

    /// <summary>
    /// Handles create-secret requests for a vault.
    /// </summary>
    /// <param name="httpContext">The HTTP context.</param>
    /// <param name="vaultName">The vault name.</param>
    /// <param name="request">The create request body.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The HTTP result.</returns>
    public async Task<IResult> Handle(HttpContext httpContext, string vaultName, CreateSecretRequest request, CancellationToken cancellationToken)
    {
        _logger.LogInformation("CreateSecret called for vault {VaultName} name {Name}", vaultName, request.Name);

        if (string.IsNullOrWhiteSpace(request.Name) || string.IsNullOrWhiteSpace(request.Value))
        {
            return Results.BadRequest(new { error = "Invalid request", details = "name and value are required" });
        }

        if (request.Name.Length > 127 || !SecretConstants.SecretNameRegex.IsMatch(request.Name))
        {
            return Results.BadRequest(new { error = "Invalid request", details = "Secret name must be 1–127 characters containing only letters, digits, and hyphens." });
        }

        if (request.Value.Length > SecretConstants.MaxSecretValueLength)
        {
            return Results.BadRequest(new { error = "Invalid request", details = $"Secret value must not exceed {SecretConstants.MaxSecretValueLength:N0} characters." });
        }

        var command = new Vault.Core.Models.CreateSecretCommand(request.Name, request.Value, request.ReaderGroup);
        var context = RequestContextMapper.FromHttpContext(httpContext);
        var result = await _secretsService.CreateSecretAsync(vaultName, command, context, cancellationToken);

        if (!result.IsSuccess)
        {
            return ResultMapper.MapFailure(result.Error, result.Details, result.StatusCode, httpContext.Response.Headers["X-Correlation-ID"].ToString());
        }

        var response = result.Value!;
        var location = $"{ApiConstants.RoutePrefix}/vaults/{vaultName}/secrets/{response.Name}";
        httpContext.Response.Headers.ETag = response.ETag;

        return Results.Created(location, new
        {
            name = response.Name,
            createdAt = response.CreatedAt,
            lastUpdatedAt = response.LastUpdatedAt,
        });
    }
}
