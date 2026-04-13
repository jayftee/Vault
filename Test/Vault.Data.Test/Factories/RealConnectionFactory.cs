// <copyright file="RealConnectionFactory.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System;
using System.Data;

using Microsoft.Data.SqlClient;
using Vault.Data.Interfaces;

namespace Vault.Data.Test;

/// <summary>
/// Helper classes for testing, such as fake or real connection factories.
/// These are internal to avoid accidental use in production code.
/// </summary>
internal class RealConnectionFactory : ISqlConnectionFactory
{
    private readonly string _connectionString;

    /// <summary>
    /// Initializes a new instance of the <see cref="RealConnectionFactory"/> class.
    /// </summary>
    /// <param name="connectionString">The connection string to use for the database connection. If not provided, the environment variable VAULT_TEST_CONNECTION will be used, or a default connection string will be used.</param>
    public RealConnectionFactory(string? connectionString = null)
    {
        // Prefer environment variable VAULT_TEST_CONNECTION, otherwise use provided or default to nostromo/potato with Windows auth
        _connectionString = Environment.GetEnvironmentVariable("VAULT_TEST_CONNECTION")
                            ?? connectionString
                            ?? "Server=nostromo;Database=potato;Integrated Security=true;Encrypt=True;TrustServerCertificate=False;";
    }

    /// <inheritdoc/>
    public IDbConnection CreateConnection()
    {
        return new SqlConnection(_connectionString);
    }
}
