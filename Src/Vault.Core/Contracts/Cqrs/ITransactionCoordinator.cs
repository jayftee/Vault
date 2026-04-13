namespace Vault.Core.Contracts.Cqrs;

/// <summary>
/// Coordinates transactional execution boundaries for command handling.
/// </summary>
public interface ITransactionCoordinator
{
    /// <summary>
    /// Begins a transaction.
    /// </summary>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Transaction handle.</returns>
    Task<ITransactionHandle> BeginAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Represents an active transaction handle.
/// </summary>
public interface ITransactionHandle : IAsyncDisposable
{
    /// <summary>
    /// Commits the transaction.
    /// </summary>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Task completion.</returns>
    Task CommitAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Rolls back the transaction.
    /// </summary>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Task completion.</returns>
    Task RollbackAsync(CancellationToken cancellationToken = default);
}
