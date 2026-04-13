
using Microsoft.Extensions.DependencyInjection;
using Vault.Core.Contracts.Cqrs;

namespace Vault.Core.Services.Cqrs;

/// <summary>
/// Default command dispatcher implementation.
/// </summary>
public sealed class CommandBus : ICommandBus
{
    private readonly IServiceProvider _serviceProvider;

    /// <summary>
    /// Initializes a new instance of the <see cref="CommandBus"/> class.
    /// </summary>
    /// <param name="serviceProvider">Service provider.</param>
    public CommandBus(IServiceProvider serviceProvider)
    {
        _serviceProvider = serviceProvider;
    }

    /// <inheritdoc/>
    public Task<TResult> DispatchAsync<TCommand, TResult>(TCommand command, CancellationToken cancellationToken = default)
    {
        var behaviors = _serviceProvider.GetServices<IPipelineBehavior<TCommand, TResult>>().ToList();
        var handler = _serviceProvider.GetRequiredService<ICommandHandler<TCommand, TResult>>();

        Func<Task<TResult>> executeHandler = () => handler.HandleAsync(command, cancellationToken);

        var pipeline = behaviors
            .AsEnumerable()
            .Reverse()
            .Aggregate(executeHandler, (next, behavior) => () => behavior.HandleAsync(command, next, cancellationToken));

        return pipeline();
    }
}
