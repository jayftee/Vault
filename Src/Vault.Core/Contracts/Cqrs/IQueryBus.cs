namespace Vault.Core.Contracts.Cqrs;

/// <summary>
/// Dispatches queries to their handlers.
/// </summary>
public interface IQueryBus
{
    /// <summary>
    /// Dispatches a query.
    /// </summary>
    /// <typeparam name="TQuery">Query type.</typeparam>
    /// <typeparam name="TResult">Result type.</typeparam>
    /// <param name="query">Query payload.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The query result.</returns>
    Task<TResult> DispatchAsync<TQuery, TResult>(TQuery query, CancellationToken cancellationToken = default);
}
