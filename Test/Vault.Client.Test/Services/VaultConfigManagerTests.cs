// <copyright file="VaultConfigManagerTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Text;

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

using Vault.Client.Caching;
using Vault.Client.Interfaces;
using Vault.Client.Models;
using Vault.Client.Services;
using Vault.Common.Security;

namespace Vault.Client.Test.Services;

/// <summary>
/// Tests singleton behavior and file resolution logic for config manager.
/// </summary>
public sealed class VaultConfigManagerTests
{
    /// <summary>
    /// Verifies the manager returns a singleton wrapper per resolved template path.
    /// </summary>
    [Fact]
    public void GetConfig_SameTemplate_ReturnsSingletonInstance()
    {
        var tempDir = CreateTempTemplateDirectory(out var fileName);
        try
        {
            var manager = BuildManager(tempDir, new NoopSecretProvider());

            var config1 = manager.GetConfig(fileName);
            var config2 = manager.GetConfig(fileName);

            Assert.Same(config1, config2);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    /// <summary>
    /// Verifies clearing one cache entry forces a new wrapper instance.
    /// </summary>
    [Fact]
    public void ClearConfigCache_RemovesSingleEntry()
    {
        var tempDir = CreateTempTemplateDirectory(out var fileName);
        try
        {
            var manager = BuildManager(tempDir, new NoopSecretProvider());

            var config1 = manager.GetConfig(fileName);
            manager.ClearConfigCache(fileName);
            var config2 = manager.GetConfig(fileName);

            Assert.NotSame(config1, config2);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    private static string CreateTempTemplateDirectory(out string fileName)
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"vault-client-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        fileName = "test.json.tmpl";
        var fullPath = Path.Combine(tempDir, fileName);
        File.WriteAllText(fullPath, "{\"name\":\"ok\"}", Encoding.UTF8);

        return tempDir;
    }

    private static VaultConfigManager BuildManager(string configDirectory, IVaultSecretProvider provider)
    {
        var options = Options.Create(new VaultClientOptions { ConfigDirectory = configDirectory });
        return new VaultConfigManager(
            new JsonTemplateLoader(NullLoggerFactory.Instance),
            provider,
            new InMemorySecretCache(NullLoggerFactory.Instance),
            new VaultUriParser(NullLoggerFactory.Instance),
            options,
            NullLoggerFactory.Instance);
    }

    private sealed class NoopSecretProvider : IVaultSecretProvider
    {
        public Task<SelfDestructSecret> GetSecretAsync(string vaultName, string secretName, CancellationToken cancellationToken = default)
        {
            throw new InvalidOperationException("No secret fetch expected in this test.");
        }
    }
}
