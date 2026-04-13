// <copyright file="HealthRoutes.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Vault.Data.Interfaces;

namespace Vault.RestApi;

/// <summary>
/// Defines health check endpoints.
/// </summary>
public static class HealthRoutes
{
    /// <summary>
    /// Maps liveness, readiness, and operational status endpoints.
    /// </summary>
    /// <param name="app">The web application instance.</param>
    public static void MapHealthRoutes(this WebApplication app)
    {
        var health = app.MapGroup($"{ApiConstants.RoutePrefix}/health")
            .WithTags("Health");

        // AQ-016: liveness — no auth, no DB, used by load balancers and IIS monitors.
        health.MapGet("/live", () => Results.Ok())
            .WithName("Liveness")
            .WithSummary("Check if the service is alive")
            .WithDescription("Returns 200 OK if the service process is running.")
            .Produces(StatusCodes.Status200OK)
            .AllowAnonymous();

        // AQ-016: readiness — no auth, real DB probe.
        health.MapGet("/ready", async (ISqlConnectionFactory connectionFactory, CancellationToken cancellationToken) =>
        {
            try
            {
                using var connection = connectionFactory.CreateConnection();
                if (connection is System.Data.Common.DbConnection dbConn)
                {
                    await dbConn.OpenAsync(cancellationToken);
                }
                else
                {
                    connection.Open();
                }

                return Results.Ok();
            }
            catch
            {
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            }
        })
        .WithName("Readiness")
        .WithSummary("Check if the service is ready")
        .WithDescription("Returns 200 OK if the service can connect to the database, otherwise 503.")
        .Produces(StatusCodes.Status200OK)
        .Produces(StatusCodes.Status503ServiceUnavailable)
        .AllowAnonymous();

        // AQ-017/018: full operational status — requires Windows authentication.
        health.MapGet("/status", async (Handlers.HealthStatusHandler handler, HttpContext httpContext, CancellationToken cancellationToken) =>
            await handler.Handle(httpContext, cancellationToken))
            .WithName("HealthStatus")
            .WithSummary("Operational status")
            .WithDescription("Returns queue depth, telemetry counters, database status, and uptime. Requires authentication.")
            .Produces(StatusCodes.Status200OK)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces(StatusCodes.Status503ServiceUnavailable)
            .RequireAuthorization();
    }
}
