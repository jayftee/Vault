using Vault.Core.Models.Cqrs;

namespace Vault.Core.Contracts.Cqrs;

/// <summary>
/// Persists audit entries emitted by business-layer pipelines.
/// </summary>
public interface IAuditSink
{
    /// <summary>
    /// Writes an audit entry.
    /// </summary>
    /// <param name="entry">Audit entry payload.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Task completion.</returns>
    Task WriteAsync(AuditEntry entry, CancellationToken cancellationToken = default);
}
