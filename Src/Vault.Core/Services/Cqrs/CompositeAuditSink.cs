using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models.Cqrs;

namespace Vault.Core.Services.Cqrs;

/// <summary>
/// Fans out audit entries to multiple <see cref="IAuditSink"/> implementations.
/// </summary>
public sealed class CompositeAuditSink : IAuditSink
{
    private readonly IAuditSink[] _sinks;

    /// <summary>
    /// Initializes a new instance of the <see cref="CompositeAuditSink"/> class.
    /// </summary>
    /// <param name="sinks">Ordered collection of sinks to write to.</param>
    public CompositeAuditSink(params IAuditSink[] sinks)
    {
        _sinks = sinks;
    }

    /// <inheritdoc/>
    public async Task WriteAsync(AuditEntry entry, CancellationToken cancellationToken = default)
    {
        foreach (var sink in _sinks)
        {
            await sink.WriteAsync(entry, cancellationToken);
        }
    }
}
