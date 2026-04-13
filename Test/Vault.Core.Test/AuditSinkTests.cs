using System.Threading.Channels;

using Microsoft.Extensions.Logging.Abstractions;
using Vault.Common;
using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models.Cqrs;
using Vault.Core.Services.Cqrs;

namespace Vault.Core.Test;

public class AuditSinkTests
{
    private static AuditEntry MakeEntry(string operation = "ReadSecret") =>
        new(
            VaultName: "vault-a",
            SecretName: "sec",
            Operation: operation,
            PerformedBy: "user",
            PerformedBySid: "S-1-5-32-545",
            CallerIp: "127.0.0.1",
            Success: true,
            StatusCode: 200,
            Details: null,
            ApiVersion: "v1",
            CorrelationId: Guid.NewGuid().ToString(),
            PerformedAtUtc: DateTime.UtcNow);

    [Fact]
    public async Task CompositeAuditSink_WriteAsync_DeliversToAllSinks()
    {
        var sinkA = new CapturingSink();
        var sinkB = new CapturingSink();
        var composite = new CompositeAuditSink(sinkA, sinkB);
        var entry = MakeEntry();

        await composite.WriteAsync(entry);

        Assert.Single(sinkA.Entries);
        Assert.Single(sinkB.Entries);
        Assert.Same(entry, sinkA.Entries[0]);
        Assert.Same(entry, sinkB.Entries[0]);
    }

    [Fact]
    public async Task CompositeAuditSink_WriteAsync_DeliversInOrder()
    {
        var order = new List<string>();
        var sinkA = new OrderedSink(order, "A");
        var sinkB = new OrderedSink(order, "B");
        var composite = new CompositeAuditSink(sinkA, sinkB);

        await composite.WriteAsync(MakeEntry());

        Assert.Equal(["A", "B"], order);
    }

    [Fact]
    public async Task CompositeAuditSink_WriteAsync_WithNoSinks_Completes()
    {
        var composite = new CompositeAuditSink();

        // Should not throw
        await composite.WriteAsync(MakeEntry());
    }

    [Fact]
    public async Task CompositeAuditSink_WriteAsync_ForwardsCancellationToken()
    {
        var sink = new TokenCapturingSink();
        var composite = new CompositeAuditSink(sink);
        using var cts = new CancellationTokenSource();

        await composite.WriteAsync(MakeEntry(), cts.Token);

        Assert.Equal(cts.Token, sink.LastToken);
    }

    [Fact]
    public async Task AuditQueueSink_WriteAsync_EnqueuesEntry()
    {
        var channel = Channel.CreateUnbounded<AuditEntry>();
        var telemetry = new AuditTelemetry();
        var sink = new AuditQueueSink(channel, telemetry, NullLogger<AuditQueueSink>.Instance);
        var entry = MakeEntry();

        await sink.WriteAsync(entry);

        Assert.True(channel.Reader.TryRead(out var dequeued));
        Assert.Same(entry, dequeued);
    }

    [Fact]
    public async Task AuditQueueSink_WriteAsync_WhenQueueFull_DropsAndIncrementsCounter()
    {
        // BoundedChannelFullMode.Wait causes TryWrite to return false when full,
        // which is what AuditQueueSink uses to detect and count dropped entries.
        var channel = Channel.CreateBounded<AuditEntry>(new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.Wait });
        var telemetry = new AuditTelemetry();
        var sink = new AuditQueueSink(channel, telemetry, NullLogger<AuditQueueSink>.Instance);

        // Fill the channel to capacity
        await channel.Writer.WriteAsync(MakeEntry());

        // This write should be dropped (TryWrite returns false when channel is full in Wait mode)
        await sink.WriteAsync(MakeEntry("extra"));

        Assert.Equal(1, telemetry.Dropped);
    }

    [Fact]
    public async Task AuditQueueSink_WriteAsync_WhenQueueHasCapacity_DoesNotIncrementDropped()
    {
        var channel = Channel.CreateUnbounded<AuditEntry>();
        var telemetry = new AuditTelemetry();
        var sink = new AuditQueueSink(channel, telemetry, NullLogger<AuditQueueSink>.Instance);

        await sink.WriteAsync(MakeEntry());

        Assert.Equal(0, telemetry.Dropped);
    }

    [Fact]
    public async Task LoggingAuditSink_Regular200_LogsAtInformationLevel()
    {
        var logger = new CapturingLogger();
        var sink = new LoggingAuditSink(logger);
        var entry = MakeEntry() with { StatusCode = 200, Success = true };

        await sink.WriteAsync(entry);

        Assert.Single(logger.Entries);
        Assert.Equal(Microsoft.Extensions.Logging.LogLevel.Information, logger.Entries[0].Level);
    }

    [Fact]
    public async Task LoggingAuditSink_Status401_LogsAtWarningLevel()
    {
        var logger = new CapturingLogger();
        var sink = new LoggingAuditSink(logger);
        var entry = MakeEntry() with { StatusCode = 401, Success = false };

        await sink.WriteAsync(entry);

        Assert.Equal(Microsoft.Extensions.Logging.LogLevel.Warning, logger.Entries[0].Level);
    }

    [Fact]
    public async Task LoggingAuditSink_Status403_LogsAtWarningLevel()
    {
        var logger = new CapturingLogger();
        var sink = new LoggingAuditSink(logger);
        var entry = MakeEntry() with { StatusCode = 403, Success = false };

        await sink.WriteAsync(entry);

        Assert.Equal(Microsoft.Extensions.Logging.LogLevel.Warning, logger.Entries[0].Level);
    }

    [Fact]
    public async Task LoggingAuditSink_Status500_LogsAtInformationLevel()
    {
        var logger = new CapturingLogger();
        var sink = new LoggingAuditSink(logger);
        var entry = MakeEntry() with { StatusCode = 500, Success = false };

        await sink.WriteAsync(entry);

        Assert.Equal(Microsoft.Extensions.Logging.LogLevel.Information, logger.Entries[0].Level);
    }

    [Fact]
    public async Task LoggingAuditSink_ReturnsCompletedTask()
    {
        var logger = new CapturingLogger();
        var sink = new LoggingAuditSink(logger);

        var task = sink.WriteAsync(MakeEntry());

        Assert.True(task.IsCompletedSuccessfully);
        await task;
    }

    private sealed class CapturingSink : IAuditSink
    {
        public List<AuditEntry> Entries { get; } = [];

        public Task WriteAsync(AuditEntry entry, CancellationToken cancellationToken = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }
    }

    private sealed class OrderedSink(List<string> order, string name) : IAuditSink
    {
        public Task WriteAsync(AuditEntry entry, CancellationToken cancellationToken = default)
        {
            order.Add(name);
            return Task.CompletedTask;
        }
    }

    private sealed class TokenCapturingSink : IAuditSink
    {
        public CancellationToken LastToken { get; private set; }

        public Task WriteAsync(AuditEntry entry, CancellationToken cancellationToken = default)
        {
            LastToken = cancellationToken;
            return Task.CompletedTask;
        }
    }

    private sealed class CapturingLogger : Microsoft.Extensions.Logging.ILogger<LoggingAuditSink>
    {
        public List<(Microsoft.Extensions.Logging.LogLevel Level, string Message)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;

        public void Log<TState>(
            Microsoft.Extensions.Logging.LogLevel logLevel,
            Microsoft.Extensions.Logging.EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            Entries.Add((logLevel, formatter(state, exception)));
        }
    }
}
