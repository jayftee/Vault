// <copyright file="VaultConfigTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Text;
using System.Text.Json;

using Microsoft.Extensions.Logging.Abstractions;

using Vault.Client.Caching;
using Vault.Client.Interfaces;
using Vault.Client.Services;
using Vault.Common.Security;

namespace Vault.Client.Test.Services;

/// <summary>
/// Tests lazy secret fetch behavior for one template.
/// </summary>
public sealed class VaultConfigTests
{
    /// <summary>
    /// Verifies static JSON values are returned without vault resolution.
    /// </summary>
    /// <returns>A task representing the asynchronous test.</returns>
    [Fact]
    public async Task GetValueAsync_StaticStringValue_ReturnsDirectValue()
    {
        var config = BuildConfig(
            new Dictionary<string, JsonElement>
            {
                ["name"] = JsonDocument.Parse("\"vault\"").RootElement.Clone(),
            },
            new FakeSecretProvider());

        var value = await config.GetValueAsync("name");

        Assert.Equal("vault", value);
    }

    /// <summary>
    /// Verifies static JSON number values are returned as expected.
    /// </summary>
    /// <returns>A task representing the asynchronous test.</returns>
    [Fact]
    public async Task GetValueAsync_StaticNumberValue_ReturnsNumberValue()
    {
        var config = BuildConfig(
            new Dictionary<string, JsonElement>
            {
                ["port"] = JsonDocument.Parse("8080").RootElement.Clone(),
            },
            new FakeSecretProvider());

        var value = await config.GetValueAsync("port");

        Assert.NotNull(value);
        Assert.True(value is long or double, "Expected numeric value to be long or double.");
        Assert.Equal(8080d, Convert.ToDouble(value));
    }

    /// <summary>
    /// Verifies static JSON object values are returned as JsonElement.
    /// </summary>
    /// <returns>A task representing the asynchronous test.</returns>
    [Fact]
    public async Task GetValueAsync_StaticJsonObject_ReturnsJsonElement()
    {
        var config = BuildConfig(
            new Dictionary<string, JsonElement>
            {
                ["config"] = JsonDocument.Parse("{\"a\":1}").RootElement.Clone(),
            },
            new FakeSecretProvider());

        var value = await config.GetValueAsync("config");

        Assert.IsType<JsonElement>(value);
    }

    /// <summary>
    /// Verifies vault-backed secrets are returned as SelfDestructSecret.
    /// </summary>
    /// <returns>A task representing the asynchronous test.</returns>
    [Fact]
    public async Task GetValueAsync_VaultSecret_ReturnsSelfDestructSecret()
    {
        var provider = new FakeSecretProvider();
        provider.Set("potato", "carrot", "secret-value");

        var config = BuildConfig(
            new Dictionary<string, JsonElement>
            {
                ["secret"] = JsonDocument.Parse("\"vault://potato/carrot\"").RootElement.Clone(),
            },
            provider);

        var result = await config.GetValueAsync("secret");

        Assert.IsType<SelfDestructSecret>(result);

        var secret = (SelfDestructSecret)result;
        string? readValue = null;
        secret.ConsumeBytes(bytes => readValue = Encoding.UTF8.GetString(bytes));

        Assert.Equal("secret-value", readValue);
    }

    /// <summary>
    /// Verifies type segment in vault URI is silently ignored.
    /// </summary>
    /// <returns>A task representing the asynchronous test.</returns>
    [Fact]
    public async Task GetValueAsync_VaultSecretWithType_IgnoresTypeSegment()
    {
        var provider = new FakeSecretProvider();
        provider.Set("potato", "carrot", "secret-value");

        var config = BuildConfig(
            new Dictionary<string, JsonElement>
            {
                ["secret"] = JsonDocument.Parse("\"vault://potato/carrot/json\"").RootElement.Clone(),
            },
            provider);

        var result = await config.GetValueAsync("secret");

        Assert.IsType<SelfDestructSecret>(result);
    }

    /// <summary>
    /// Verifies repeated secret reads reuse the cached provider result.
    /// </summary>
    /// <returns>A task representing the asynchronous test.</returns>
    [Fact]
    public async Task GetValueAsync_SecretValue_CachesProviderCall()
    {
        var provider = new FakeSecretProvider();
        provider.Set("potato", "carrot", "hello");

        var config = BuildConfig(
            new Dictionary<string, JsonElement>
            {
                ["secret"] = JsonDocument.Parse("\"vault://potato/carrot\"").RootElement.Clone(),
            },
            provider);

        var value1 = await config.GetValueAsync("secret");
        var value2 = await config.GetValueAsync("secret");

        Assert.IsType<SelfDestructSecret>(value1);
        Assert.IsType<SelfDestructSecret>(value2);
        Assert.Equal(1, provider.CallCount);
    }

    /// <summary>
    /// Verifies prefetch warms the cache for all requested keys.
    /// </summary>
    /// <returns>A task representing the asynchronous test.</returns>
    [Fact]
    public async Task PrefetchAsync_FetchesAllRequestedKeys()
    {
        var provider = new FakeSecretProvider();
        provider.Set("potato", "carrot1", "1");
        provider.Set("potato", "carrot2", "2");

        var config = BuildConfig(
            new Dictionary<string, JsonElement>
            {
                ["one"] = JsonDocument.Parse("\"vault://potato/carrot1\"").RootElement.Clone(),
                ["two"] = JsonDocument.Parse("\"vault://potato/carrot2\"").RootElement.Clone(),
            },
            provider);

        await config.PrefetchAsync(new[] { "one", "two" });

        Assert.Equal(2, provider.CallCount);
    }

    private static VaultConfig BuildConfig(IReadOnlyDictionary<string, JsonElement> data, IVaultSecretProvider provider)
    {
        return new VaultConfig(
            data,
            provider,
            new InMemorySecretCache(NullLoggerFactory.Instance),
            new VaultUriParser(NullLoggerFactory.Instance),
            NullLoggerFactory.Instance);
    }

    private sealed class FakeSecretProvider : IVaultSecretProvider
    {
        private readonly Dictionary<string, byte[]> values = new(StringComparer.OrdinalIgnoreCase);

        public int CallCount { get; private set; }

        /// <summary>
        /// Returns a stored secret as SelfDestructSecret for the requested vault secret.
        /// </summary>
        /// <param name="vaultName">Vault name.</param>
        /// <param name="secretName">Secret name.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>A SelfDestructSecret wrapping the stored secret bytes.</returns>
        public Task<SelfDestructSecret> GetSecretAsync(string vaultName, string secretName, CancellationToken cancellationToken = default)
        {
            this.CallCount++;

            var key = BuildKey(vaultName, secretName);
            if (!this.values.TryGetValue(key, out var value))
            {
                throw new KeyNotFoundException($"Secret not found: {key}");
            }

            // Create a pinned buffer from the stored bytes
            var buffer = new PinnedBuffer<byte>(value.Length);
            value.CopyTo(buffer.Span);
            buffer.Length = value.Length;

            return Task.FromResult(new SelfDestructSecret(buffer));
        }

        public void Set(string vaultName, string secretName, string value)
        {
            this.values[BuildKey(vaultName, secretName)] = Encoding.UTF8.GetBytes(value);
        }

        private static string BuildKey(string vaultName, string secretName)
        {
            return $"{vaultName}/{secretName}";
        }
    }
}
