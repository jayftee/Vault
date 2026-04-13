// <copyright file="HealthStatusHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Threading.Channels;

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Vault.Common;
using Vault.Core.Models;
using Vault.Core.Models.Cqrs;
using Vault.Data.Interfaces;

namespace Vault.RestApi.Handlers;

/// <summary>
/// Returns the operational health status of the Vault API.
/// Requires Windows authentication — any authenticated caller is permitted.
/// </summary>
internal sealed class HealthStatusHandler
{
    private readonly AuditTelemetry _telemetry;
    private readonly Channel<AuditEntry> _channel;
    private readonly ISqlConnectionFactory _connectionFactory;
    private readonly AuditOptions _auditOptions;

    /// <summary>
    /// Initializes a new instance of the <see cref="HealthStatusHandler"/> class.
    /// </summary>
    /// <param name="telemetry">The audit telemetry counters and start time.</param>
    /// <param name="channel">The bounded audit queue channel.</param>
    /// <param name="connectionFactory">The factory used to create SQL connections for the DB probe.</param>
    /// <param name="auditOptions">The audit configuration options.</param>
    public HealthStatusHandler(
        AuditTelemetry telemetry,
        Channel<AuditEntry> channel,
        ISqlConnectionFactory connectionFactory,
        IOptions<AuditOptions> auditOptions)
    {
        _telemetry = telemetry;
        _channel = channel;
        _connectionFactory = connectionFactory;
        _auditOptions = auditOptions.Value;
    }

    /// <summary>
    /// Handles the health status request.
    /// </summary>
    /// <param name="httpContext">The HTTP context.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The health status JSON result.</returns>
    public async Task<IResult> Handle(HttpContext httpContext, CancellationToken cancellationToken)
    {
        if (httpContext.User?.Identity?.IsAuthenticated != true)
        {
            return Results.Unauthorized();
        }

        var dbOnline = await ProbeDatabase(cancellationToken);

        var failoverFiles = GetFailoverFileInfo();

        var now = DateTime.UtcNow;
        var uptime = now - _telemetry.StartedAtUtc;

        var status = !dbOnline ? "Unhealthy"
            : failoverFiles.Count > 0 ? "Degraded"
            : "Healthy";

        var response = new
        {
            status,
            startedAtUtc = _telemetry.StartedAtUtc,
            uptimeSeconds = (long)uptime.TotalSeconds,
            database = new { online = dbOnline },
            auditQueue = new
            {
                depth = _channel.Reader.Count,
                capacity = _auditOptions.QueueCapacity,
                dropped = _telemetry.Dropped,
                flushFailures = _telemetry.FlushFailures,
                failoverFiles = failoverFiles.Count,
                oldestFailoverFileUtc = failoverFiles.Count > 0 ? failoverFiles.Min(f => f.LastWriteTimeUtc) : (DateTime?)null,
            },
            operations = new
            {
                reads = _telemetry.Reads,
                lists = _telemetry.Lists,
                creates = _telemetry.Creates,
                updates = _telemetry.Updates,
                deletes = _telemetry.Deletes,
                restores = _telemetry.Restores,
            },
        };

        var statusCode = status == "Unhealthy" ? StatusCodes.Status503ServiceUnavailable : StatusCodes.Status200OK;
        return Results.Json(response, statusCode: statusCode);
    }

    private async Task<bool> ProbeDatabase(CancellationToken cancellationToken)
    {
        try
        {
            using var connection = _connectionFactory.CreateConnection();
            if (connection is System.Data.Common.DbConnection dbConn)
            {
                await dbConn.OpenAsync(cancellationToken);
                return true;
            }

            connection.Open();
            return true;
        }
        catch
        {
            return false;
        }
    }

    private List<FileInfo> GetFailoverFileInfo()
    {
        try
        {
            if (string.IsNullOrWhiteSpace(_auditOptions.FailoverSqlPath)
                || !Directory.Exists(_auditOptions.FailoverSqlPath))
            {
                return new List<FileInfo>();
            }

            return new DirectoryInfo(_auditOptions.FailoverSqlPath)
                .GetFiles("failed_insert_*.sql")
                .ToList();
        }
        catch
        {
            return new List<FileInfo>();
        }
    }
}
