using System.Threading.Channels;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Vault.Common;
using Vault.Core.Models;
using Vault.Core.Models.Cqrs;
using Vault.Data.Interfaces;

namespace Vault.Core.Services.Cqrs;

/// <summary>
/// Background service that drains the audit entry channel and inserts records into the database
/// one row at a time. Flushes when either the batch size or the timer interval is reached,
/// whichever comes first.
/// On flush failure: writes a failover SQL INSERT file, sends an alert e-mail,
/// and emits a Serilog warning.
/// </summary>
public sealed class AuditDrainService : BackgroundService
{
    private readonly Channel<AuditEntry> _channel;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly AuditTelemetry _telemetry;
    private readonly IEmailNotifier _emailNotifier;
    private readonly IOptions<AuditOptions> _options;
    private readonly ILogger<AuditDrainService> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="AuditDrainService"/> class.
    /// </summary>
    public AuditDrainService(
        Channel<AuditEntry> channel,
        IServiceScopeFactory scopeFactory,
        AuditTelemetry telemetry,
        IEmailNotifier emailNotifier,
        IOptions<AuditOptions> options,
        ILogger<AuditDrainService> logger)
    {
        _channel = channel;
        _scopeFactory = scopeFactory;
        _telemetry = telemetry;
        _emailNotifier = emailNotifier;
        _options = options;
        _logger = logger;
    }

    /// <inheritdoc/>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var opts = _options.Value;
        var timer = new PeriodicTimer(TimeSpan.FromMinutes(opts.FlushIntervalMinutes));

        var batch = new List<AuditEntry>(opts.FlushBatchSize);

        while (!stoppingToken.IsCancellationRequested)
        {
            // Wait for either a timer tick or a cancellation.
            // We check the queue for pending entries on each loop iteration as well.
            var timerFired = false;
            try
            {
                // Try to drain up to FlushBatchSize entries without blocking.
                while (batch.Count < opts.FlushBatchSize
                    && _channel.Reader.TryRead(out var entry))
                {
                    batch.Add(entry);
                }

                // If batch is full, flush immediately without waiting for the timer.
                if (batch.Count >= opts.FlushBatchSize)
                {
                    await FlushAsync(batch, stoppingToken);
                    batch.Clear();
                    continue;
                }

                // Otherwise wait for the next timer tick (or cancellation).
                timerFired = await timer.WaitForNextTickAsync(stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            if (timerFired && batch.Count > 0)
            {
                await FlushAsync(batch, stoppingToken);
                batch.Clear();
            }
        }

        // Final drain on shutdown — flush whatever is left.
        while (_channel.Reader.TryRead(out var remaining))
        {
            batch.Add(remaining);
        }

        if (batch.Count > 0)
        {
            // CancellationToken.None is intentional here: stoppingToken is already cancelled at
            // this point (the host is shutting down), so passing it would cause the flush to
            // throw OperationCanceledException and lose audit entries that are already dequeued.
            // The final drain must be allowed to complete unconditionally.
            await FlushAsync(batch, CancellationToken.None);
        }
    }

    private async Task FlushAsync(List<AuditEntry> batch, CancellationToken cancellationToken)
    {
        try
        {
            await using var scope = _scopeFactory.CreateAsyncScope();
            var repo = scope.ServiceProvider.GetRequiredService<IAuditLogRepository>();

            foreach (var entry in batch)
            {
                var log = new Data.Models.AuditLog(
                    LogId:          0,
                    CorrelationId:  Guid.Parse(entry.CorrelationId),
                    VaultName:      entry.VaultName,
                    SecretName:     entry.SecretName,
                    Operation:      entry.Operation,
                    IPAddress:      entry.CallerIp,
                    Success:        entry.Success,
                    StatusCode:     entry.StatusCode,
                    Details:        entry.Details,
                    PerformedBy:    entry.PerformedBy,
                    PerformedBySid: entry.PerformedBySid,
                    ApiVersion:     entry.ApiVersion,
                    PerformedAt:    entry.PerformedAtUtc);

                await repo.InsertAsync(log, cancellationToken);
            }
        }
        catch (Exception ex)
        {
            _telemetry.IncrementFlushFailures();
            var opts = _options.Value;
            var now = DateTime.UtcNow;

            // Write failover SQL file.
            var fileName = $"failed_insert_{now:yyyyMMdd-HHmmss}.sql";
            var filePath = Path.Combine(opts.FailoverSqlPath, fileName);

            try
            {
                Directory.CreateDirectory(opts.FailoverSqlPath);
                var sql = AuditSqlGenerator.Generate(batch);
                await File.WriteAllTextAsync(filePath, sql, cancellationToken);

                _logger.LogWarning(
                    ex,
                    "Audit flush failed — {Count} entries written to failover file '{FilePath}'. Manual replay required.",
                    batch.Count,
                    filePath);
            }
            catch (Exception fileEx)
            {
                _logger.LogError(
                    fileEx,
                    "Audit flush failed AND failover file could not be written. {Count} audit entries lost. Original error: {OriginalError}",
                    batch.Count,
                    ex.Message);
            }

            // Send alert e-mail — notification only, no payload.
            var recipients = (opts.AlertRecipients ?? string.Empty)
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

            if (recipients.Length > 0)
            {
                var subject = $"[Vault] Audit flush failure — {batch.Count} entries — {now:u}";
                var body = $"""
                    Vault audit drain service failed to insert {batch.Count} audit log entries.

                    A failover SQL file has been written for manual replay:
                      {filePath}

                    Timestamp (UTC): {now:O}
                    Error: {ex.Message}

                    Run the SQL file against the VaultDatabase to restore the missing audit records.
                    """;

                await _emailNotifier.SendAsync(recipients, subject, body, CancellationToken.None);
            }
        }
    }
}
