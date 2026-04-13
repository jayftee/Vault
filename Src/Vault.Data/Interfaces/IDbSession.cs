// <copyright file="IDbSession.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Data;

namespace Vault.Data.Interfaces;

/// <summary>
/// Represents a unit-of-work session that owns a single database connection and an optional
/// transaction for the lifetime of a request.  Repositories that participate in the request
/// transaction inject this interface instead of <see cref="ISqlConnectionFactory"/>.
/// </summary>
public interface IDbSession : IAsyncDisposable
{
    /// <summary>
    /// Gets the open (or lazily-opened) database connection for this session.
    /// </summary>
    IDbConnection Connection { get; }

    /// <summary>
    /// Gets the active transaction, or <c>null</c> when no transaction is in progress.
    /// </summary>
    IDbTransaction? Transaction { get; }

    /// <summary>
    /// Opens the underlying connection (if not already open) and begins a database transaction.
    /// </summary>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>A task that completes when the transaction has been started.</returns>
    Task BeginTransactionAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Commits the active transaction.
    /// </summary>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>A task that completes when the transaction has been committed.</returns>
    Task CommitAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Rolls back the active transaction.
    /// </summary>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>A task that completes when the transaction has been rolled back.</returns>
    Task RollbackAsync(CancellationToken cancellationToken = default);
}
