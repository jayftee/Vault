// <copyright file="ConfigHelper.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System;

using Microsoft.Extensions.Configuration;

namespace Vault.Data.Test.TestHelpers;

/// <summary>
/// Helper class to load configuration for tests, such as connection strings. This allows us to keep secrets out of source control and easily switch between different configurations (e.g., local, CI, etc.) without changing code.
/// </summary>
public static class ConfigHelper
{
        /// <summary>
        /// Gets the connection string for the Vault database from configuration.
        /// It first checks appsettings.json, then falls back to environment variables.
        /// </summary>
        /// <returns>The connection string if found; otherwise, null.</returns>
    public static string? GetVaultConnectionString()
    {
        var builder = new ConfigurationBuilder()
            .SetBasePath(AppContext.BaseDirectory)
            .AddJsonFile("appsettings.json", optional: true, reloadOnChange: false)
            .AddEnvironmentVariables();

        var config = builder.Build();

        var connectionString = config.GetConnectionString("VaultDatabase");

        if (!string.IsNullOrWhiteSpace(connectionString))
        {
            return connectionString;
        }

        // Fallback to env var
        return Environment.GetEnvironmentVariable("VAULT_TEST_CONNECTION");
    }
}
