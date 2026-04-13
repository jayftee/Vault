using System.Diagnostics;

using Microsoft.Extensions.Logging;
using Vault.Core.Contracts.Cqrs;

namespace Vault.Core.Services.Cqrs;

/// <summary>
/// Emits correlation-aware logs around CQRS handler execution.
/// </summary>
/// <typeparam name="TMessage">Message type.</typeparam>
/// <typeparam name="TResult">Result type.</typeparam>
public sealed class CorrelationLoggingPipelineBehavior<TMessage, TResult> : IPipelineBehavior<TMessage, TResult>
{
    private readonly ILogger<CorrelationLoggingPipelineBehavior<TMessage, TResult>> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="CorrelationLoggingPipelineBehavior{TMessage, TResult}"/> class.
    /// </summary>
    /// <param name="logger">Logger.</param>
    public CorrelationLoggingPipelineBehavior(ILogger<CorrelationLoggingPipelineBehavior<TMessage, TResult>> logger)
    {
        _logger = logger;
    }

    /// <inheritdoc/>
    public async Task<TResult> HandleAsync(TMessage message, Func<Task<TResult>> next, CancellationToken cancellationToken = default)
    {
        var correlationId = (message as IRequestContextCarrier)?.Context.CorrelationId ?? string.Empty;
        var messageType = typeof(TMessage).Name;
        var timer = Stopwatch.StartNew();

        _logger.LogInformation("Handling {MessageType} CorrelationId={CorrelationId}", messageType, correlationId);

        try
        {
            var result = await next();
            timer.Stop();

            _logger.LogInformation(
                "Handled {MessageType} CorrelationId={CorrelationId} ElapsedMs={ElapsedMs}",
                messageType,
                correlationId,
                timer.ElapsedMilliseconds);

            return result;
        }
        catch (Exception exception)
        {
            timer.Stop();

            _logger.LogError(
                exception,
                "Failed {MessageType} CorrelationId={CorrelationId} ElapsedMs={ElapsedMs}",
                messageType,
                correlationId,
                timer.ElapsedMilliseconds);

            throw;
        }
    }
}
