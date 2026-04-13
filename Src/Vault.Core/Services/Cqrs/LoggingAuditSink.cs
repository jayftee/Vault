
using Microsoft.Extensions.Logging;
using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models.Cqrs;

namespace Vault.Core.Services.Cqrs;

/// <summary>
/// Audit sink that emits structured log entries for every audit event.
/// </summary>
public sealed class LoggingAuditSink : IAuditSink
{
    private readonly ILogger<LoggingAuditSink> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="LoggingAuditSink"/> class.
    /// </summary>
    /// <param name="logger">Logger.</param>
    public LoggingAuditSink(ILogger<LoggingAuditSink> logger)
    {
        _logger = logger;
    }

    /// <inheritdoc/>
    public Task WriteAsync(AuditEntry entry, CancellationToken cancellationToken = default)
    {
        // Auth failures are security events — log at Warning so they surface in alerting.
        var level = entry.StatusCode is 401 or 403 ? LogLevel.Warning : LogLevel.Information;

        _logger.Log(
            level,
            "Audit Operation={Operation} VaultName={VaultName} SecretName={SecretName} PerformedBy={PerformedBy} PerformedBySid={PerformedBySid} Success={Success} StatusCode={StatusCode} CallerIp={CallerIp} ApiVersion={ApiVersion} CorrelationId={CorrelationId} PerformedAtUtc={PerformedAtUtc:O}",
            entry.Operation,
            entry.VaultName,
            entry.SecretName,
            entry.PerformedBy,
            entry.PerformedBySid,
            entry.Success,
            entry.StatusCode,
            entry.CallerIp,
            entry.ApiVersion,
            entry.CorrelationId,
            entry.PerformedAtUtc);

        return Task.CompletedTask;
    }
}
