// <copyright file="ThrowingAuditSink.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models.Cqrs;

namespace Vault.Command.Test.Fakes;

/// <summary>
/// Audit sink test double that always throws, used to verify audit failures are
/// swallowed and do not propagate as operation failures.
/// </summary>
internal sealed class ThrowingAuditSink : IAuditSink
{
    /// <inheritdoc/>
    public Task WriteAsync(AuditEntry entry, CancellationToken cancellationToken = default) =>
        Task.FromException(new InvalidOperationException("Simulated audit sink failure."));
}
