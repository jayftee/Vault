// <copyright file="RestoreSecretHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Threading;
using Microsoft.Extensions.Logging;
using Vault.Core.Contracts;

namespace Vault.RestApi.Handlers;

/// <summary>
/// Handles restore-secret requests.
/// </summary>
public sealed class RestoreSecretHandler
{
    private readonly ILogger<RestoreSecretHandler> _logger;
    private readonly ISecretsService _secretsService;

    /// <summary>
    /// Initializes a new instance of the <see cref="RestoreSecretHandler"/> class.
    /// </summary>
    /// <param name="secretsService">The business service.</param>
    /// <param name="logger">The logger.</param>
    public RestoreSecretHandler(ISecretsService secretsService, ILogger<RestoreSecretHandler> logger)
    {
        _secretsService = secretsService;
        _logger = logger;
    }

    /// <summary>
    /// Handles restore-secret requests for a vault.
    /// </summary>
    /// <param name="httpContext">The HTTP context.</param>
    /// <param name="vaultName">The vault name.</param>
    /// <param name="name">The secret name.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The HTTP result.</returns>
    public async Task<IResult> Handle(HttpContext httpContext, string vaultName, string name, CancellationToken cancellationToken)
    {
        _logger.LogInformation("RestoreSecret called for vault {VaultName} name {Name}", vaultName, name);

        var context = RequestContextMapper.FromHttpContext(httpContext);
        var result = await _secretsService.RestoreSecretAsync(vaultName, name, context, cancellationToken);
        if (!result.IsSuccess)
        {
            return ResultMapper.MapFailure(result.Error, result.Details, result.StatusCode, httpContext.Response.Headers["X-Correlation-ID"].ToString());
        }

        var response = result.Value!;
        return Results.Ok(response);
    }
}
