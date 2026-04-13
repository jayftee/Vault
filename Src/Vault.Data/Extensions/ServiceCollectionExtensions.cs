// <copyright file="ServiceCollectionExtensions.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Vault.Data.Factories;
using Vault.Data.Interfaces;
using Vault.Data.Repositories;
using Vault.Data.Sessions;
using Vault.GuardClauses;

namespace Vault.Data.Extensions;

/// <summary>
/// Extension methods for setting up Vault data services in an <see cref="IServiceCollection"/>.
/// </summary>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Adds Vault data services to the specified <see cref="IServiceCollection"/>.
    /// This includes setting up the SQL connection factory with the connection string from configuration.
    /// Throws an exception if the connection string is missing or invalid.
    /// </summary>
    /// <param name="services">The service collection to add the services to.</param>
    /// <param name="configuration">The application configuration to retrieve the connection string from.</param>
    /// <returns>The updated service collection.</returns>
    public static IServiceCollection AddVaultData(this IServiceCollection services, IConfiguration configuration)
    {
        var connectionString = configuration.GetConnectionString("VaultDatabase");

        if (string.IsNullOrEmpty(connectionString))
        {
            throw new ArgumentException("VaultDatabase connection string is missing in configuration.", nameof(configuration));
        }

        services.AddSingleton<ISqlConnectionFactory>(sp => new SqlConnectionFactory(connectionString, sp.GetService<ILoggerFactory>()));
        services.AddScoped<IDbSession, SqlDbSession>();
        services.AddScoped<ISecretRepository, SecretRepository>();
        services.AddScoped<IVaultRepository, VaultRepository>();
        services.AddScoped<IVaultKeyRepository, VaultKeyRepository>();
        services.AddScoped<IAuditLogRepository, AuditLogRepository>();

        return services;
    }
}
