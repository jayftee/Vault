using System.Threading.Channels;

using Microsoft.Extensions.Logging;
using Vault.Common;
using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models.Cqrs;

namespace Vault.Core.Services.Cqrs;

/// <summary>
/// Non-blocking <see cref="IAuditSink"/> that enqueues audit entries into a bounded
/// <see cref="Channel{T}"/> for asynchronous draining by <see cref="AuditDrainService"/>.
/// </summary>
public sealed class AuditQueueSink : IAuditSink
{
    private readonly ChannelWriter<AuditEntry> _writer;
    private readonly AuditTelemetry _telemetry;
    private readonly ILogger<AuditQueueSink> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="AuditQueueSink"/> class.
    /// </summary>
    /// <param name="channel">The shared audit entry channel.</param>
    /// <param name="telemetry">Runtime telemetry counters.</param>
    /// <param name="logger">Logger.</param>
    public AuditQueueSink(
        Channel<AuditEntry> channel,
        AuditTelemetry telemetry,
        ILogger<AuditQueueSink> logger)
    {
        _writer = channel.Writer;
        _telemetry = telemetry;
        _logger = logger;
    }

    /// <inheritdoc/>
    public Task WriteAsync(AuditEntry entry, CancellationToken cancellationToken = default)
    {
        if (!_writer.TryWrite(entry))
        {
            _telemetry.IncrementDropped();
            _logger.LogWarning(
                "Audit entry dropped — queue is full. Operation={Operation} VaultName={VaultName} CorrelationId={CorrelationId}",
                entry.Operation,
                entry.VaultName,
                entry.CorrelationId);
        }

        return Task.CompletedTask;
    }
}
