using System.ComponentModel.DataAnnotations;

namespace Vault.GuardClauses;

/// <summary>
/// The class containing extension methods for <see cref="IGuardClause"/> for model validation.
/// </summary>
public static partial class GuardClauseExtensions
{
    /// <summary>
    /// Throws an <see cref="ArgumentException"/> when the model fails DataAnnotations validation.
    /// </summary>
    /// <typeparam name="T">The model type.</typeparam>
    /// <param name="guardClause">The guard clause.</param>
    /// <param name="input">The model instance to validate.</param>
    /// <param name="parameterName">The parameter name associated with <paramref name="input"/>.</param>
    /// <returns><paramref name="input"/> when valid.</returns>
    public static T InvalidModel<T>(this IGuardClause guardClause, T input, string parameterName)
        where T : class
    {
        Guard.Against.NullOrWhiteSpace(parameterName, nameof(parameterName));

        if (input is null)
        {
            throw new ArgumentNullException(parameterName);
        }

        var validationResults = new List<ValidationResult>();
        var validationContext = new ValidationContext(input);

        if (Validator.TryValidateObject(input, validationContext, validationResults, validateAllProperties: true))
        {
            return input;
        }

        var message = string.Join("; ", validationResults
            .Select(r => r.ErrorMessage)
            .Where(m => !string.IsNullOrWhiteSpace(m)));

        throw new ArgumentException(message, parameterName);
    }
}
