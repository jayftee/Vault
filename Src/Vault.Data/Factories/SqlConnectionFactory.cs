// <copyright file="SqlConnectionFactory.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Data;

using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Vault.Data.Interfaces;
using Vault.GuardClauses;

namespace Vault.Data.Factories;

/// <summary>
/// Provides a factory for creating SQL connections.
/// </summary>
public class SqlConnectionFactory : ISqlConnectionFactory
{
    private readonly string _connectionString;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<SqlConnectionFactory> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="SqlConnectionFactory"/> class.
    /// </summary>
    /// <param name="connectionString">The connection string for the SQL database.</param>
    /// <param name="loggerFactory">The logger factory.</param>
    public SqlConnectionFactory(string connectionString, ILoggerFactory? loggerFactory = null)
    {
        Guard.Against.NullOrEmpty(connectionString, nameof(connectionString));

        _connectionString = connectionString;

        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;

        _logger = _loggerFactory.CreateLogger<SqlConnectionFactory>();
    }

    /// <inheritdoc/>
    public IDbConnection CreateConnection()
    {
        return new SqlConnection(_connectionString);
    }
}
