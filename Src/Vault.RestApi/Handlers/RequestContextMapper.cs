// <copyright file="RequestContextMapper.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Claims;

using Vault.Core.Models;

namespace Vault.RestApi.Handlers;

/// <summary>
/// Maps HTTP context data to a <see cref="RequestContext"/>.
/// </summary>
internal static class RequestContextMapper
{
    /// <summary>
    /// Creates a <see cref="RequestContext"/> from the given <paramref name="httpContext"/>.
    /// </summary>
    /// <param name="httpContext">The current HTTP context.</param>
    /// <returns>A populated <see cref="RequestContext"/>.</returns>
    public static RequestContext FromHttpContext(HttpContext httpContext)
    {
        var user = httpContext.User;
        var callerIdentity = user?.Identity?.Name ?? "unknown";
        var callerSid = user?.FindFirst(ClaimTypes.PrimarySid)?.Value
            ?? user?.FindFirst(ClaimTypes.Sid)?.Value
            ?? string.Empty;

        var callerGroupSids = user?.Claims
            .Where(c => c.Type == ClaimTypes.GroupSid)
            .Select(c => c.Value)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray()
            ?? Array.Empty<string>();

        var correlationId = string.IsNullOrWhiteSpace(httpContext.TraceIdentifier)
            ? Guid.NewGuid().ToString("N")
            : httpContext.TraceIdentifier;

        var remoteIp = httpContext.Connection.RemoteIpAddress?.ToString();

        return new RequestContext(
            callerIdentity,
            callerSid,
            callerGroupSids,
            correlationId,
            remoteIp,
            ApiConstants.Version);
    }
}
