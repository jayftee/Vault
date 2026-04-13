using System.Reflection;

using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models;

namespace Vault.Core.Services.Cqrs;

/// <summary>
/// Validates messages before invoking CQRS handlers.
/// </summary>
/// <typeparam name="TMessage">Message type.</typeparam>
/// <typeparam name="TResult">Result type.</typeparam>
public sealed class ValidationPipelineBehavior<TMessage, TResult> : IPipelineBehavior<TMessage, TResult>
{
    private readonly IEnumerable<IValidator<TMessage>> _validators;

    /// <summary>
    /// Initializes a new instance of the <see cref="ValidationPipelineBehavior{TMessage, TResult}"/> class.
    /// </summary>
    /// <param name="validators">Validators for the given message type.</param>
    public ValidationPipelineBehavior(IEnumerable<IValidator<TMessage>> validators)
    {
        _validators = validators;
    }

    /// <inheritdoc/>
    public Task<TResult> HandleAsync(TMessage message, Func<Task<TResult>> next, CancellationToken cancellationToken = default)
    {
        var failures = _validators
            .SelectMany(v => v.Validate(message))
            .Where(e => e is not null)
            .ToList();

        if (failures.Count == 0)
        {
            return next();
        }

        var firstFailure = failures[0];

        if (!TryCreateBusinessResultFailure(firstFailure, out var failureResult))
        {
            throw new InvalidOperationException($"Validation failed for {typeof(TMessage).Name}, but result type {typeof(TResult).Name} is not supported by validation behavior.");
        }

        return Task.FromResult(failureResult);
    }

    private static bool TryCreateBusinessResultFailure(BusinessError error, out TResult failureResult)
    {
        failureResult = default!;

        if (!typeof(TResult).IsGenericType || typeof(TResult).GetGenericTypeDefinition() != typeof(BusinessResult<>))
        {
            return false;
        }

        var failureMethod = typeof(TResult).GetMethod(
            nameof(BusinessResult<object>.Failure),
            BindingFlags.Public | BindingFlags.Static,
            binder: null,
            types: [typeof(BusinessError)],
            modifiers: null);

        if (failureMethod is null)
        {
            return false;
        }

        var result = failureMethod.Invoke(obj: null, parameters: [error]);

        if (result is not TResult typed)
        {
            return false;
        }

        failureResult = typed;

        return true;
    }
}
