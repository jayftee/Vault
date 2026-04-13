using Vault.Core.Contracts.Cqrs;

namespace Vault.Core.Services.Cqrs;

/// <summary>
/// Wraps command handling in a transaction boundary.
/// </summary>
/// <typeparam name="TMessage">Message type.</typeparam>
/// <typeparam name="TResult">Result type.</typeparam>
public sealed class TransactionPipelineBehavior<TMessage, TResult> : IPipelineBehavior<TMessage, TResult>
{
    private readonly ITransactionCoordinator _transactionCoordinator;

    /// <summary>
    /// Initializes a new instance of the <see cref="TransactionPipelineBehavior{TMessage, TResult}"/> class.
    /// </summary>
    /// <param name="transactionCoordinator">Transaction coordinator.</param>
    public TransactionPipelineBehavior(ITransactionCoordinator transactionCoordinator)
    {
        _transactionCoordinator = transactionCoordinator;
    }

    /// <inheritdoc/>
    public async Task<TResult> HandleAsync(TMessage message, Func<Task<TResult>> next, CancellationToken cancellationToken = default)
    {
        if (message is not ICommandMessage)
        {
            return await next();
        }

        await using var transaction = await _transactionCoordinator.BeginAsync(cancellationToken);

        try
        {
            var result = await next();
            await transaction.CommitAsync(cancellationToken);

            return result;
        }
        catch
        {
            await transaction.RollbackAsync(cancellationToken);
            throw;
        }
    }
}
