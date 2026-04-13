// <copyright file="FakeAuditSink.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models.Cqrs;

namespace Vault.Command.Test.Fakes;

/// <summary>
/// In-memory test double for <see cref="IAuditSink"/>.
/// </summary>
internal sealed class FakeAuditSink : IAuditSink
{
    private readonly List<AuditEntry> _entries = [];

    /// <summary>Gets all audit entries written so far.</summary>
    public IReadOnlyList<AuditEntry> Entries => _entries.AsReadOnly();

    /// <inheritdoc/>
    public Task WriteAsync(AuditEntry entry, CancellationToken cancellationToken = default)
    {
        _entries.Add(entry);
        return Task.CompletedTask;
    }
}
