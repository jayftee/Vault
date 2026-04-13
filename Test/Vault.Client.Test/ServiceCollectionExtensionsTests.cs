// <copyright file="ServiceCollectionExtensionsTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

using Vault.Client.Interfaces;

namespace Vault.Client.Test;

/// <summary>
/// Tests DI registration extensions.
/// </summary>
public sealed class ServiceCollectionExtensionsTests
{
    /// <summary>
    /// Verifies dependency injection registration exposes the config manager service.
    /// </summary>
    [Fact]
    public void AddVaultClient_RegistersRequiredServices()
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["VaultClient:ConfigDirectory"] = "c:/tmp/config",
        }).Build();

        var services = new ServiceCollection();
        services.AddVaultClient(configuration);

        using var provider = services.BuildServiceProvider();
        var manager = provider.GetService<IVaultConfigManager>();

        Assert.NotNull(manager);
    }
}
