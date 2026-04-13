
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Vault.Common;
using Vault.Core.Contracts;
using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models;
using Vault.Core.Services.Cqrs;

namespace Vault.Core.Test;

public class CqrsDispatcherTests
{
    [Fact]
    public async Task CommandBus_DispatchAsync_ResolvesAndInvokesHandler()
    {
        var services = new ServiceCollection();
        services.AddScoped<ICommandHandler<FakeCommand, int>, FakeCommandHandler>();
        services.AddScoped<ICommandBus, CommandBus>();

        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();

        var bus = scope.ServiceProvider.GetRequiredService<ICommandBus>();

        var result = await bus.DispatchAsync<FakeCommand, int>(new FakeCommand(41));

        Assert.Equal(42, result);
    }

    [Fact]
    public async Task QueryBus_DispatchAsync_ResolvesAndInvokesHandler()
    {
        var services = new ServiceCollection();
        services.AddScoped<IQueryHandler<FakeQuery, string>, FakeQueryHandler>();
        services.AddScoped<IQueryBus, QueryBus>();

        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();

        var bus = scope.ServiceProvider.GetRequiredService<IQueryBus>();

        var result = await bus.DispatchAsync<FakeQuery, string>(new FakeQuery("vault"));

        Assert.Equal("vault-ok", result);
    }

    [Fact]
    public async Task CommandBus_DispatchAsync_ThrowsWhenHandlerMissing()
    {
        var services = new ServiceCollection();
        services.AddScoped<ICommandBus, CommandBus>();

        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();

        var bus = scope.ServiceProvider.GetRequiredService<ICommandBus>();

        await Assert.ThrowsAsync<InvalidOperationException>(
            async () => await bus.DispatchAsync<FakeCommand, int>(new FakeCommand(1)));
    }

    [Fact]
    public async Task CommandBus_DispatchAsync_WhenValidationFails_ReturnsBusinessFailureWithoutRunningHandler()
    {
        var services = new ServiceCollection();
        services.AddScoped<ICommandHandler<ValidatedCommand, BusinessResult<string>>, ValidatedCommandHandler>();
        services.AddScoped<IValidator<ValidatedCommand>, ValidatedCommandValidator>();
        services.AddScoped(typeof(IPipelineBehavior<,>), typeof(ValidationPipelineBehavior<,>));
        services.AddScoped<ICommandBus, CommandBus>();

        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();

        var bus = scope.ServiceProvider.GetRequiredService<ICommandBus>();
        var result = await bus.DispatchAsync<ValidatedCommand, BusinessResult<string>>(new ValidatedCommand(string.Empty));

        Assert.False(result.IsSuccess);
        Assert.NotNull(result.ErrorInfo);
        Assert.Equal("validation.required", result.ErrorInfo!.Code);
        Assert.Equal(400, result.ErrorInfo.StatusCode);
        Assert.Equal("Name is required.", result.ErrorInfo.Details);
    }

    [Fact]
    public async Task CorrelationLoggingPipelineBehavior_LogsCorrelationId()
    {
        var messages = new List<string>();
        var logger = new InMemoryLogger<CorrelationLoggingPipelineBehavior<CorrelatedQuery, string>>(messages);
        var behavior = new CorrelationLoggingPipelineBehavior<CorrelatedQuery, string>(logger);

        var correlationId = "corr-123";
        var message = new CorrelatedQuery(
            "value",
            new RequestContext("user", "S-1-5-32-545", [], correlationId, "127.0.0.1", "v1"));

        var result = await behavior.HandleAsync(message, () => Task.FromResult("ok"));

        Assert.Equal("ok", result);
        Assert.Contains(messages, m => m.Contains(correlationId, StringComparison.Ordinal));
    }

    [Fact]
    public async Task TransactionPipelineBehavior_WhenCommandSucceeds_Commits()
    {
        var coordinator = new FakeTransactionCoordinator();
        var behavior = new TransactionPipelineBehavior<FakeTransactionalCommand, int>(coordinator);

        var result = await behavior.HandleAsync(new FakeTransactionalCommand(), () => Task.FromResult(7));

        Assert.Equal(7, result);
        Assert.Equal(1, coordinator.Begins);
        Assert.Equal(1, coordinator.Commits);
        Assert.Equal(0, coordinator.Rollbacks);
    }

    [Fact]
    public async Task TransactionPipelineBehavior_WhenCommandThrows_RollsBack()
    {
        var coordinator = new FakeTransactionCoordinator();
        var behavior = new TransactionPipelineBehavior<FakeTransactionalCommand, int>(coordinator);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            behavior.HandleAsync(new FakeTransactionalCommand(), () => throw new InvalidOperationException("boom")));

        Assert.Equal(1, coordinator.Begins);
        Assert.Equal(0, coordinator.Commits);
        Assert.Equal(1, coordinator.Rollbacks);
    }

    [Fact]
    public async Task TransactionPipelineBehavior_WhenMessageIsNotCommand_DoesNotStartTransaction()
    {
        var coordinator = new FakeTransactionCoordinator();
        var behavior = new TransactionPipelineBehavior<FakeNonCommandMessage, string>(coordinator);

        var result = await behavior.HandleAsync(new FakeNonCommandMessage(), () => Task.FromResult("ok"));

        Assert.Equal("ok", result);
        Assert.Equal(0, coordinator.Begins);
        Assert.Equal(0, coordinator.Commits);
        Assert.Equal(0, coordinator.Rollbacks);
    }

    [Fact]
    public async Task AuditPipelineBehavior_WhenAuditableSucceeds_WritesSuccessEntry()
    {
        var sink = new FakeAuditSink();
        var behavior = new AuditPipelineBehavior<CorrelatedQuery, string>(
            sink, new FakeClock(), Options.Create(new AuditOptions()), new AuditTelemetry());

        var context = new RequestContext("user", "S-1-5-32-545", [], "corr-ok", "127.0.0.1", "v1");
        var message = new CorrelatedQuery("value", context);

        var result = await behavior.HandleAsync(message, () => Task.FromResult("ok"));

        Assert.Equal("ok", result);
        Assert.Single(sink.Entries);
        Assert.True(sink.Entries[0].Success);
        Assert.Equal("corr-ok", sink.Entries[0].CorrelationId);
        Assert.Equal("ReadSecret", sink.Entries[0].Operation);
    }

    [Fact]
    public async Task AuditPipelineBehavior_WhenAuditableThrows_WritesFailureEntry()
    {
        var sink = new FakeAuditSink();
        var behavior = new AuditPipelineBehavior<CorrelatedQuery, string>(
            sink, new FakeClock(), Options.Create(new AuditOptions()), new AuditTelemetry());

        var context = new RequestContext("user", "S-1-5-32-545", [], "corr-fail", "127.0.0.1", "v1");
        var message = new CorrelatedQuery("value", context);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            behavior.HandleAsync(message, () => throw new InvalidOperationException("boom")));

        Assert.Single(sink.Entries);
        Assert.False(sink.Entries[0].Success);
        Assert.Equal("corr-fail", sink.Entries[0].CorrelationId);
        Assert.Contains("boom", sink.Entries[0].Details ?? string.Empty, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AuditPipelineBehavior_WhenBusinessResultFails_WritesFailureEntry()
    {
        var sink = new FakeAuditSink();
        var behavior = new AuditPipelineBehavior<CorrelatedQuery, BusinessResult<string>>(
            sink, new FakeClock(), Options.Create(new AuditOptions()), new AuditTelemetry());

        var context = new RequestContext("user", "S-1-5-32-545", [], "corr-business-fail", "127.0.0.1", "v1");
        var message = new CorrelatedQuery("value", context);

        var result = await behavior.HandleAsync(
            message,
            () => Task.FromResult(BusinessResult<string>.Failure("validation.failed", "Validation failed", 400, "name required")));

        Assert.False(result.IsSuccess);
        Assert.Single(sink.Entries);
        Assert.False(sink.Entries[0].Success);
        Assert.Equal("corr-business-fail", sink.Entries[0].CorrelationId);
        Assert.Contains("name required", sink.Entries[0].Details ?? string.Empty, StringComparison.Ordinal);
        Assert.Equal(400, sink.Entries[0].StatusCode);
    }

    [Fact]
    public async Task AuditPipelineBehavior_WhenBusinessResultIs403_WritesFailureEntryWithStatusCodeAndCallerIp()
    {
        var sink = new FakeAuditSink();
        var behavior = new AuditPipelineBehavior<CorrelatedQuery, BusinessResult<string>>(
            sink, new FakeClock(), Options.Create(new AuditOptions()), new AuditTelemetry());

        var context = new RequestContext("svc-account", "S-1-5-32-546", [], "corr-forbidden", "10.0.0.1", "v1");
        var message = new CorrelatedQuery("value", context);

        var result = await behavior.HandleAsync(
            message,
            () => Task.FromResult(BusinessResult<string>.Failure("authorization.forbidden", "Forbidden", 403)));

        Assert.False(result.IsSuccess);
        Assert.Single(sink.Entries);
        Assert.False(sink.Entries[0].Success);
        Assert.Equal(403, sink.Entries[0].StatusCode);
        Assert.Equal("10.0.0.1", sink.Entries[0].CallerIp);
        Assert.Equal("corr-forbidden", sink.Entries[0].CorrelationId);
    }

    [Fact]
    public async Task CommandPipeline_WithTransactionAndAudit_WhenSuccess_CommitsAndWritesSuccessAudit()
    {
        var services = new ServiceCollection();
        var coordinator = new FakeTransactionCoordinator();
        var sink = new FakeAuditSink();

        services.AddSingleton<ITransactionCoordinator>(coordinator);
        services.AddSingleton<IAuditSink>(sink);
        services.AddSingleton<IClock>(new FakeClock());
        services.AddSingleton(Options.Create(new AuditOptions()));
        services.AddSingleton<AuditTelemetry>();
        services.AddScoped<ICommandBus, CommandBus>();
        services.AddScoped<ICommandHandler<AuditedTransactionalCommand, string>, AuditedTransactionalCommandHandler>();
        services.AddScoped(typeof(IPipelineBehavior<,>), typeof(TransactionPipelineBehavior<,>));
        services.AddScoped(typeof(IPipelineBehavior<,>), typeof(AuditPipelineBehavior<,>));

        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();

        var bus = scope.ServiceProvider.GetRequiredService<ICommandBus>();
        var context = new RequestContext("user", "S-1-5-32-545", [], "corr-atomic-ok", "127.0.0.1", "v1");

        var result = await bus.DispatchAsync<AuditedTransactionalCommand, string>(new AuditedTransactionalCommand(context, ShouldThrow: false));

        Assert.Equal("ok", result);
        Assert.Equal(1, coordinator.Begins);
        Assert.Equal(1, coordinator.Commits);
        Assert.Equal(0, coordinator.Rollbacks);
        Assert.Single(sink.Entries);
        Assert.True(sink.Entries[0].Success);
    }

    [Fact]
    public async Task CommandPipeline_WithTransactionAndAudit_WhenFailure_RollsBackAndWritesFailureAudit()
    {
        var services = new ServiceCollection();
        var coordinator = new FakeTransactionCoordinator();
        var sink = new FakeAuditSink();

        services.AddSingleton<ITransactionCoordinator>(coordinator);
        services.AddSingleton<IAuditSink>(sink);
        services.AddSingleton<IClock>(new FakeClock());
        services.AddSingleton(Options.Create(new AuditOptions()));
        services.AddSingleton<AuditTelemetry>();
        services.AddScoped<ICommandBus, CommandBus>();
        services.AddScoped<ICommandHandler<AuditedTransactionalCommand, string>, AuditedTransactionalCommandHandler>();
        services.AddScoped(typeof(IPipelineBehavior<,>), typeof(TransactionPipelineBehavior<,>));
        services.AddScoped(typeof(IPipelineBehavior<,>), typeof(AuditPipelineBehavior<,>));

        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();

        var bus = scope.ServiceProvider.GetRequiredService<ICommandBus>();
        var context = new RequestContext("user", "S-1-5-32-545", [], "corr-atomic-fail", "127.0.0.1", "v1");

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            bus.DispatchAsync<AuditedTransactionalCommand, string>(new AuditedTransactionalCommand(context, ShouldThrow: true)));

        Assert.Equal(1, coordinator.Begins);
        Assert.Equal(0, coordinator.Commits);
        Assert.Equal(1, coordinator.Rollbacks);
        Assert.Single(sink.Entries);
        Assert.False(sink.Entries[0].Success);
    }

    [Fact]
    public async Task AuditPipelineBehavior_WhenReadAuditDisabled_DoesNotWriteToSink()
    {
        var sink = new FakeAuditSink();
        var options = new AuditOptions { EnableReadAudit = false, EnableMutationAudit = true };
        var behavior = new AuditPipelineBehavior<CorrelatedQuery, string>(
            sink, new FakeClock(), Options.Create(options), new AuditTelemetry());

        var context = new RequestContext("user", "S-1-5-32-545", [], "corr-noaudit", "127.0.0.1", "v1");
        var message = new CorrelatedQuery("value", context);

        var result = await behavior.HandleAsync(message, () => Task.FromResult("ok"));

        Assert.Equal("ok", result);
        Assert.Empty(sink.Entries);
    }

    [Fact]
    public async Task AuditPipelineBehavior_WhenMutationAuditDisabled_DoesNotWriteToSink()
    {
        var sink = new FakeAuditSink();
        var options = new AuditOptions { EnableMutationAudit = false, EnableReadAudit = true };
        var behavior = new AuditPipelineBehavior<AuditedTransactionalCommand, string>(
            sink, new FakeClock(), Options.Create(options), new AuditTelemetry());

        var context = new RequestContext("user", "S-1-5-32-545", [], "corr-mut", "127.0.0.1", "v1");
        var message = new AuditedTransactionalCommand(context, ShouldThrow: false);

        await behavior.HandleAsync(message, () => Task.FromResult("ok"));

        Assert.Empty(sink.Entries);
    }

    [Fact]
    public async Task AuditPipelineBehavior_WhenReadAuditDisabledAndThrows_DoesNotWriteToSink()
    {
        var sink = new FakeAuditSink();
        var options = new AuditOptions { EnableReadAudit = false };
        var behavior = new AuditPipelineBehavior<CorrelatedQuery, string>(
            sink, new FakeClock(), Options.Create(options), new AuditTelemetry());

        var context = new RequestContext("user", "S-1-5-32-545", [], "corr-x", "127.0.0.1", "v1");
        var message = new CorrelatedQuery("value", context);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            behavior.HandleAsync(message, () => throw new InvalidOperationException("boom")));

        Assert.Empty(sink.Entries);
    }

    [Fact]
    public async Task AuditPipelineBehavior_ReadOperation_IncrementsReadsTelemetry()
    {
        var sink = new FakeAuditSink();
        var telemetry = new AuditTelemetry();
        var behavior = new AuditPipelineBehavior<CorrelatedQuery, string>(
            sink, new FakeClock(), Options.Create(new AuditOptions()), telemetry);

        var context = new RequestContext("user", "S-1-5-32-545", [], "corr-tel", "127.0.0.1", "v1");
        var message = new CorrelatedQuery("value", context);

        await behavior.HandleAsync(message, () => Task.FromResult("ok"));

        Assert.Equal(1, telemetry.Reads);
        Assert.Equal(0, telemetry.Lists);
        Assert.Equal(0, telemetry.Creates);
    }

    [Fact]
    public async Task AuditPipelineBehavior_UpdateOperation_IncrementsUpdatesTelemetry()
    {
        var sink = new FakeAuditSink();
        var telemetry = new AuditTelemetry();
        var behavior = new AuditPipelineBehavior<AuditedTransactionalCommand, string>(
            sink, new FakeClock(), Options.Create(new AuditOptions()), telemetry);

        var context = new RequestContext("user", "S-1-5-32-545", [], "corr-upd", "127.0.0.1", "v1");

        await behavior.HandleAsync(new AuditedTransactionalCommand(context, false), () => Task.FromResult("ok"));

        Assert.Equal(1, telemetry.Updates);
        Assert.Equal(0, telemetry.Reads);
    }

    [Fact]
    public async Task AuditPipelineBehavior_TelemetryIncrementedEvenWhenAuditingDisabled()
    {
        var sink = new FakeAuditSink();
        var telemetry = new AuditTelemetry();
        var options = new AuditOptions { EnableReadAudit = false };
        var behavior = new AuditPipelineBehavior<CorrelatedQuery, string>(
            sink, new FakeClock(), Options.Create(options), telemetry);

        var context = new RequestContext("user", "S-1-5-32-545", [], "corr-t2", "127.0.0.1", "v1");

        await behavior.HandleAsync(new CorrelatedQuery("v", context), () => Task.FromResult("ok"));

        Assert.Equal(1, telemetry.Reads);
        Assert.Empty(sink.Entries);
    }

    [Fact]
    public async Task AuditPipelineBehavior_NonAuditableMessage_NeitherWritesNorIncrements()
    {
        var sink = new FakeAuditSink();
        var telemetry = new AuditTelemetry();
        var behavior = new AuditPipelineBehavior<FakeNonCommandMessage, string>(
            sink, new FakeClock(), Options.Create(new AuditOptions()), telemetry);

        var result = await behavior.HandleAsync(new FakeNonCommandMessage(), () => Task.FromResult("ok"));

        Assert.Equal("ok", result);
        Assert.Empty(sink.Entries);
        Assert.Equal(0, telemetry.Reads + telemetry.Lists + telemetry.Creates + telemetry.Updates + telemetry.Deletes + telemetry.Restores);
    }

    private sealed record FakeCommand(int Value);

    private sealed class FakeCommandHandler : ICommandHandler<FakeCommand, int>
    {
        public Task<int> HandleAsync(FakeCommand command, CancellationToken cancellationToken = default)
        {
            return Task.FromResult(command.Value + 1);
        }
    }

    private sealed record FakeQuery(string Value);

    private sealed class FakeQueryHandler : IQueryHandler<FakeQuery, string>
    {
        public Task<string> HandleAsync(FakeQuery query, CancellationToken cancellationToken = default)
        {
            return Task.FromResult($"{query.Value}-ok");
        }
    }

    private sealed record ValidatedCommand(string Name);

    private sealed class ValidatedCommandHandler : ICommandHandler<ValidatedCommand, BusinessResult<string>>
    {
        public Task<BusinessResult<string>> HandleAsync(ValidatedCommand command, CancellationToken cancellationToken = default)
        {
            return Task.FromResult(BusinessResult<string>.Success("handler-ran"));
        }
    }

    private sealed class ValidatedCommandValidator : IValidator<ValidatedCommand>
    {
        public IReadOnlyList<BusinessError> Validate(ValidatedCommand message)
        {
            if (!string.IsNullOrWhiteSpace(message.Name))
            {
                return [];
            }

            return
            [
                new BusinessError(
                    Code: "validation.required",
                    Message: "Validation failed",
                    StatusCode: 400,
                    Details: "Name is required."),
            ];
        }
    }

    private sealed record CorrelatedQuery(string Value, RequestContext Context) : IRequestContextCarrier, IAuditableMessage
    {
        public string Operation => "ReadSecret";

        public string VaultName => "vault-a";

        public string? SecretName => Value;
    }

    private sealed record FakeTransactionalCommand : ICommandMessage;

    private sealed record AuditedTransactionalCommand(RequestContext Context, bool ShouldThrow) : ICommandMessage, IAuditableMessage
    {
        public string Operation => "UpdateSecret";

        public string VaultName => "vault-a";

        public string? SecretName => "db-password";
    }

    private sealed class AuditedTransactionalCommandHandler : ICommandHandler<AuditedTransactionalCommand, string>
    {
        public Task<string> HandleAsync(AuditedTransactionalCommand command, CancellationToken cancellationToken = default)
        {
            if (command.ShouldThrow)
            {
                throw new InvalidOperationException("boom");
            }

            return Task.FromResult("ok");
        }
    }

    private sealed record FakeNonCommandMessage;

    private sealed class FakeTransactionCoordinator : ITransactionCoordinator
    {
        public int Begins { get; private set; }

        public int Commits { get; private set; }

        public int Rollbacks { get; private set; }

        public Task<ITransactionHandle> BeginAsync(CancellationToken cancellationToken = default)
        {
            Begins++;
            return Task.FromResult<ITransactionHandle>(new Handle(this));
        }

        private sealed class Handle : ITransactionHandle
        {
            private readonly FakeTransactionCoordinator _owner;

            public Handle(FakeTransactionCoordinator owner)
            {
                _owner = owner;
            }

            public Task CommitAsync(CancellationToken cancellationToken = default)
            {
                _owner.Commits++;
                return Task.CompletedTask;
            }

            public Task RollbackAsync(CancellationToken cancellationToken = default)
            {
                _owner.Rollbacks++;
                return Task.CompletedTask;
            }

            public ValueTask DisposeAsync()
            {
                return ValueTask.CompletedTask;
            }
        }
    }

    private sealed class InMemoryLogger<TCategory> : ILogger<TCategory>
    {
        private readonly List<string> _messages;

        public InMemoryLogger(List<string> messages)
        {
            _messages = messages;
        }

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull
        {
            return null;
        }

        public bool IsEnabled(LogLevel logLevel)
        {
            return true;
        }

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            _messages.Add(formatter(state, exception));
        }
    }

    private sealed class FakeAuditSink : IAuditSink
    {
        public List<Vault.Core.Models.Cqrs.AuditEntry> Entries { get; } = [];

        public Task WriteAsync(Vault.Core.Models.Cqrs.AuditEntry entry, CancellationToken cancellationToken = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }
    }

    private sealed class FakeClock : IClock
    {
        public DateTime UtcNow => new(2026, 02, 22, 12, 00, 00, DateTimeKind.Utc);
    }
}
