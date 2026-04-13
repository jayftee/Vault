using Vault.Core.Models;

namespace Vault.Core.Contracts.Cqrs;

/// <summary>
/// Validates a CQRS message before handler execution.
/// </summary>
/// <typeparam name="TMessage">Message type.</typeparam>
public interface IValidator<in TMessage>
{
    /// <summary>
    /// Validates the message and returns zero or more validation errors.
    /// </summary>
    /// <param name="message">Message payload.</param>
    /// <returns>Validation errors, if any.</returns>
    IReadOnlyList<BusinessError> Validate(TMessage message);
}
