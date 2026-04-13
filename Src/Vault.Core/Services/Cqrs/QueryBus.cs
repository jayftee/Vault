
using Microsoft.Extensions.DependencyInjection;
using Vault.Core.Contracts.Cqrs;

namespace Vault.Core.Services.Cqrs;

/// <summary>
/// Default query dispatcher implementation.
/// </summary>
public sealed class QueryBus : IQueryBus
{
    private readonly IServiceProvider _serviceProvider;

    /// <summary>
    /// Initializes a new instance of the <see cref="QueryBus"/> class.
    /// </summary>
    /// <param name="serviceProvider">Service provider.</param>
    public QueryBus(IServiceProvider serviceProvider)
    {
        _serviceProvider = serviceProvider;
    }

    /// <inheritdoc/>
    public Task<TResult> DispatchAsync<TQuery, TResult>(TQuery query, CancellationToken cancellationToken = default)
    {
        var behaviors = _serviceProvider.GetServices<IPipelineBehavior<TQuery, TResult>>().ToList();
        var handler = _serviceProvider.GetRequiredService<IQueryHandler<TQuery, TResult>>();

        Func<Task<TResult>> executeHandler = () => handler.HandleAsync(query, cancellationToken);

        var pipeline = behaviors
            .AsEnumerable()
            .Reverse()
            .Aggregate(executeHandler, (next, behavior) => () => behavior.HandleAsync(query, next, cancellationToken));

        return pipeline();
    }
}
