// <copyright file="SqlDbSession.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Data;

using Microsoft.Data.SqlClient;
using Vault.Data.Interfaces;
using Vault.GuardClauses;

namespace Vault.Data.Sessions;

/// <summary>
/// A request-scoped database session that lazily opens a single <see cref="SqlConnection"/>
/// and manages a <see cref="SqlTransaction"/> for the lifetime of the request.
/// Repositories that require transactional behaviour inject <see cref="IDbSession"/>; the
/// <c>AuditLogRepository</c> is intentionally excluded because the drain service runs
/// in its own scope and must not share the request transaction.
/// </summary>
public sealed class SqlDbSession : IDbSession, IDisposable
{
    private readonly ISqlConnectionFactory _connectionFactory;
    private SqlConnection? _connection;
    private SqlTransaction? _transaction;

    /// <summary>
    /// Initializes a new instance of the <see cref="SqlDbSession"/> class.
    /// </summary>
    /// <param name="connectionFactory">The factory used to create the underlying SQL connection.</param>
    public SqlDbSession(ISqlConnectionFactory connectionFactory)
    {
        Guard.Against.Null(connectionFactory, nameof(connectionFactory));
        _connectionFactory = connectionFactory;
    }

    /// <inheritdoc/>
    public IDbConnection Connection => GetOrCreateConnection();

    /// <inheritdoc/>
    public IDbTransaction? Transaction => _transaction;

    /// <inheritdoc/>
    public async Task BeginTransactionAsync(CancellationToken cancellationToken = default)
    {
        var connection = GetOrCreateConnection();
        if (connection.State != ConnectionState.Open)
        {
            await connection.OpenAsync(cancellationToken);
        }

        _transaction = await connection.BeginTransactionAsync(cancellationToken) as SqlTransaction;
    }

    /// <inheritdoc/>
    public async Task CommitAsync(CancellationToken cancellationToken = default)
    {
        if (_transaction is not null)
        {
            await _transaction.CommitAsync(cancellationToken);
        }
    }

    /// <inheritdoc/>
    public async Task RollbackAsync(CancellationToken cancellationToken = default)
    {
        if (_transaction is not null)
        {
            await _transaction.RollbackAsync(cancellationToken);
        }
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        if (_transaction is not null)
        {
            await _transaction.DisposeAsync();
            _transaction = null;
        }

        if (_connection is not null)
        {
            await _connection.DisposeAsync();
            _connection = null;
        }
    }

    /// <summary>
    /// Synchronous fallback for containers that dispose synchronously.
    /// Prefer <see cref="DisposeAsync"/> for proper async cleanup.
    /// </summary>
    public void Dispose()
    {
        _transaction?.Dispose();
        _transaction = null;

        _connection?.Dispose();
        _connection = null;
    }

    private SqlConnection GetOrCreateConnection()
    {
        if (_connection is null)
        {
            _connection = (SqlConnection)_connectionFactory.CreateConnection();
        }

        return _connection;
    }
}
