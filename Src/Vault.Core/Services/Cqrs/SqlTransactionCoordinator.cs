// <copyright file="SqlTransactionCoordinator.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Core.Contracts.Cqrs;
using Vault.Data.Interfaces;

namespace Vault.Core.Services.Cqrs;

/// <summary>
/// Transaction coordinator that delegates to the request-scoped <see cref="IDbSession"/>.
/// Replaces <see cref="NoOpTransactionCoordinator"/> once real DB transactions are wired.
/// </summary>
public sealed class SqlTransactionCoordinator : ITransactionCoordinator
{
    private readonly IDbSession _session;

    /// <summary>
    /// Initializes a new instance of the <see cref="SqlTransactionCoordinator"/> class.
    /// </summary>
    /// <param name="session">The request-scoped database session.</param>
    public SqlTransactionCoordinator(IDbSession session)
    {
        _session = session;
    }

    /// <inheritdoc/>
    public async Task<ITransactionHandle> BeginAsync(CancellationToken cancellationToken = default)
    {
        await _session.BeginTransactionAsync(cancellationToken);
        return new SqlTransactionHandle(_session);
    }

    private sealed class SqlTransactionHandle : ITransactionHandle
    {
        private readonly IDbSession _session;
        private bool _completed;

        internal SqlTransactionHandle(IDbSession session)
        {
            _session = session;
        }

        public async Task CommitAsync(CancellationToken cancellationToken = default)
        {
            await _session.CommitAsync(cancellationToken);
            _completed = true;
        }

        public async Task RollbackAsync(CancellationToken cancellationToken = default)
        {
            await _session.RollbackAsync(cancellationToken);
            _completed = true;
        }

        public async ValueTask DisposeAsync()
        {
            // Safety-net: if the handle is disposed without an explicit commit or rollback
            // (e.g. an unhandled exception surfaced past the pipeline), roll back automatically.
            if (!_completed)
            {
                await _session.RollbackAsync();
            }
        }
    }
}
