using Vault.Core.Models;

namespace Vault.Core.Contracts.Cqrs;

/// <summary>
/// Exposes request context for pipeline behaviors.
/// </summary>
public interface IRequestContextCarrier
{
    /// <summary>
    /// Gets the request context.
    /// </summary>
    RequestContext Context { get; }
}
