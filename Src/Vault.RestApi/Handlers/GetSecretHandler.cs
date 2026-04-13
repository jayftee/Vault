// <copyright file="GetSecretHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Vault.Core.Contracts;

namespace Vault.RestApi.Handlers;

/// <summary>
/// Handles read-secret requests.
/// </summary>
public sealed class GetSecretHandler
{
    private readonly ILogger<GetSecretHandler> _logger;
    private readonly ISecretsService _secretsService;

    /// <summary>
    /// Initializes a new instance of the <see cref="GetSecretHandler"/> class.
    /// </summary>
    /// <param name="secretsService">The business service.</param>
    /// <param name="logger">The logger.</param>
    public GetSecretHandler(ISecretsService secretsService, ILogger<GetSecretHandler> logger)
    {
        _secretsService = secretsService;
        _logger = logger;
    }

    private enum OutputFormat
    {
        Json,
        OctetStream,
    }

    /// <summary>
    /// Handles read-secret requests for a vault.
    /// </summary>
    /// <param name="httpContext">The HTTP context.</param>
    /// <param name="vaultName">The vault name.</param>
    /// <param name="name">The secret name.</param>
    /// <param name="acceptHeader">The raw value of the HTTP <c>Accept</c> header, or <see langword="null"/> if absent.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The HTTP result.</returns>
    public async Task<IResult> Handle(
        HttpContext httpContext, string vaultName, string name, string? acceptHeader, CancellationToken cancellationToken)
    {
        _logger.LogInformation("GetSecret called for vault {VaultName} name {Name}", vaultName, name);

        // Determine output format from Accept header.
        // Absent or wildcard (*/*) -> JSON (default, backward-compatible).
        // application/json         -> JSON.
        // application/octet-stream -> raw bytes.
        // Any other explicit value -> 406 Not Acceptable.
        var outputFormat = ResolveOutputFormat(acceptHeader);
        if (outputFormat == null)
        {
            return Results.StatusCode(StatusCodes.Status406NotAcceptable);
        }

        var context = RequestContextMapper.FromHttpContext(httpContext);
        var result = await _secretsService.GetSecretAsync(vaultName, name, context, cancellationToken);
        if (!result.IsSuccess)
        {
            return ResultMapper.MapFailure(result.Error, result.Details, result.StatusCode, httpContext.Response.Headers["X-Correlation-ID"].ToString());
        }

        var response = result.Value!;
        httpContext.Response.Headers.ETag = response.ETag;

        // Branch at the response writer only -- retrieval path is always the same.
        return outputFormat == OutputFormat.OctetStream
            ? new SecretOctetStreamResult(response)
            : new SecretJsonResult(response);
    }

    /// <summary>
    /// Resolves the requested output format from a raw <c>Accept</c> header value.
    /// Returns <see langword="null"/> when the caller specified an unsupported media type.
    /// </summary>
    private static OutputFormat? ResolveOutputFormat(string? acceptHeader)
    {
        if (string.IsNullOrWhiteSpace(acceptHeader) ||
            acceptHeader.Contains("*/*", StringComparison.Ordinal) ||
            acceptHeader.Contains("application/json", StringComparison.OrdinalIgnoreCase))
        {
            return OutputFormat.Json;
        }

        if (acceptHeader.Contains("application/octet-stream", StringComparison.OrdinalIgnoreCase))
        {
            return OutputFormat.OctetStream;
        }

        return null;
    }
}
