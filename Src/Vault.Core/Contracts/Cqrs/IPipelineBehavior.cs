namespace Vault.Core.Contracts.Cqrs;

/// <summary>
/// Represents a pipeline behavior around CQRS handler execution.
/// </summary>
/// <typeparam name="TMessage">Message type (command or query).</typeparam>
/// <typeparam name="TResult">Result type.</typeparam>
public interface IPipelineBehavior<in TMessage, TResult>
{
    /// <summary>
    /// Executes behavior logic around handler invocation.
    /// </summary>
    /// <param name="message">Message payload.</param>
    /// <param name="invokeNext">Delegate that invokes the next behavior or final handler.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Pipeline result.</returns>
    Task<TResult> HandleAsync(TMessage message, Func<Task<TResult>> invokeNext, CancellationToken cancellationToken = default);
}
