// <copyright file="SqlConnectionFactoryTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Data.Factories;
using Vault.Data.Test.TestHelpers;
using Xunit;

namespace Vault.Data.Test.Repositories;

/// <summary>
/// Tests for the SqlConnectionFactory class, which is responsible for creating SQL connections. These tests ensure that the factory can be instantiated and that it creates connections with the expected connection string. The tests use a helper class to load configuration, allowing us to keep secrets out of source control and easily switch between different configurations (e.g., local, CI, etc.) without changing code.
/// </summary>
public class SqlConnectionFactoryTests
{
    /// <summary>
    /// Tests that the SqlConnectionFactory can be instantiated with a null logger factory. This ensures that the factory does not require logging to function, which is important for tests and scenarios where logging may not be set up. The test uses the ConfigHelper to get the connection string, allowing for flexible configuration management.
    /// </summary>
    [Fact]
    public void Constructor_Allows_Null_LoggerFactory()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();

        Assert.False(string.IsNullOrEmpty(connectionString), "Connection string must not be null or empty.");

        var factory = new SqlConnectionFactory(connectionString!, null);

        Assert.NotNull(factory);
    }

    /// <summary>
    /// Tests that the CreateConnection method of SqlConnectionFactory returns a connection with the expected connection string. This ensures that the factory correctly uses the provided connection string when creating connections. The test uses the ConfigHelper to get the connection string, allowing for flexible configuration management and keeping secrets out of source control.
    /// </summary>
    [Fact]
    public void CreateConnection_Returns_Connection_With_Expected_ConnectionString()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();

        Assert.False(string.IsNullOrEmpty(connectionString), "Connection string must not be null or empty.");

        var factory = new SqlConnectionFactory(connectionString!, null);

        using var conn = factory.CreateConnection();

        Assert.NotNull(conn);

        Assert.Equal(connectionString, conn.ConnectionString);
    }
}
