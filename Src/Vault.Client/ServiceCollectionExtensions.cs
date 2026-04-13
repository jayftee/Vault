// <copyright file="ServiceCollectionExtensions.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

using Serilog;

using Vault.Client.Caching;
using Vault.Client.Interfaces;
using Vault.Client.Models;
using Vault.Client.Security;
using Vault.Client.Services;

namespace Vault.Client;

/// <summary>
/// Dependency injection extensions for Vault.Client.
/// </summary>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registers Vault.Client services and Serilog logging provider integration.
    /// </summary>
    /// <param name="services">Service collection.</param>
    /// <param name="configuration">Optional configuration root.</param>
    /// <returns>Original service collection.</returns>
    public static IServiceCollection AddVaultClient(this IServiceCollection services, IConfiguration? configuration = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddLogging(logging => logging.AddSerilog(Log.Logger, dispose: false));

        if (configuration is not null)
        {
            services.Configure<VaultClientOptions>(configuration.GetSection("VaultClient"));
        }
        else
        {
            services.Configure<VaultClientOptions>(_ => { });
        }

        services.TryAddSingleton<VaultUriParser>();
        services.TryAddSingleton<JsonTemplateLoader>();
        services.TryAddSingleton<ISecretCache, InMemorySecretCache>();
        services.TryAddSingleton<IVaultSecretProvider, VaultRestApiSecretProvider>();
        services.TryAddSingleton<IVaultConfigManager, VaultConfigManager>();

        return services;
    }
}
