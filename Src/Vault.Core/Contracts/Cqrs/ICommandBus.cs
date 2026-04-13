namespace Vault.Core.Contracts.Cqrs;

/// <summary>
/// Dispatches commands to their handlers.
/// </summary>
public interface ICommandBus
{
    /// <summary>
    /// Dispatches a command.
    /// </summary>
    /// <typeparam name="TCommand">Command type.</typeparam>
    /// <typeparam name="TResult">Result type.</typeparam>
    /// <param name="command">Command payload.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The command result.</returns>
    Task<TResult> DispatchAsync<TCommand, TResult>(TCommand command, CancellationToken cancellationToken = default);
}
