// <copyright file="ResultMapper.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.RestApi.Handlers;

/// <summary>
/// Maps business-layer failures to API results.
/// </summary>
internal static class ResultMapper
{
    /// <summary>
    /// Converts a business error into an HTTP result.
    /// </summary>
    /// <param name="error">The error text.</param>
    /// <param name="details">Optional error details.</param>
    /// <param name="statusCode">The requested status code.</param>
    /// <param name="correlationId">
    /// The active request correlation ID to include in 500 responses so the client can
    /// cross-reference the body with the <c>X-Correlation-ID</c> response header and server logs.
    /// When <see langword="null"/> a new GUID is generated as a fallback.
    /// </param>
    /// <returns>The mapped API result.</returns>
    public static IResult MapFailure(string? error, string? details, int? statusCode, string? correlationId = null)
    {
        var code = statusCode.GetValueOrDefault(StatusCodes.Status500InternalServerError);

        return code switch
        {
            StatusCodes.Status400BadRequest => Results.BadRequest(new { error = error ?? "Invalid request", details }),
            StatusCodes.Status401Unauthorized => Results.Json(new { error = error ?? "Authentication required" }, statusCode: StatusCodes.Status401Unauthorized),
            StatusCodes.Status403Forbidden => Results.Json(new { error = error ?? "Access denied" }, statusCode: StatusCodes.Status403Forbidden),
            StatusCodes.Status404NotFound => Results.NotFound(new { error = error ?? "Secret not found" }),
            StatusCodes.Status409Conflict => Results.Conflict(new { error = error ?? "Concurrency conflict", details = details ?? "ETag mismatch" }),
            _ => Results.Json(
                new
                {
                    error = error ?? "Internal error",
                    correlationId = correlationId ?? Guid.NewGuid().ToString(),
                },
                statusCode: StatusCodes.Status500InternalServerError),
        };
    }

    /// <summary>
    /// Returns <see langword="true"/> if <paramref name="etag"/> is a well-formed weak ETag
    /// in the form <c>W/"&lt;value&gt;"</c> as required by RFC 7232.
    /// </summary>
    /// <param name="etag">The ETag string to validate.</param>
    /// <returns><see langword="true"/> if the ETag is a valid weak ETag; otherwise <see langword="false"/>.</returns>
    public static bool IsValidWeakEtag(string etag)
        => etag.StartsWith("W/\"", StringComparison.Ordinal)
            && etag.EndsWith('"')
            && etag.Length > 4;
}
