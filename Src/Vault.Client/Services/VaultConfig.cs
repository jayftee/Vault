// <copyright file="VaultConfig.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Text.Json;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using Vault.Client.Caching;
using Vault.Client.Interfaces;
using Vault.Common.Security;

namespace Vault.Client.Services;

/// <summary>
/// Represents one loaded JSON template and lazily resolves vault secret values.
/// </summary>
public sealed class VaultConfig : IVaultConfig
{
    private readonly IReadOnlyDictionary<string, JsonElement> _templateData;
    private readonly IVaultSecretProvider _secretProvider;
    private readonly ISecretCache _secretCache;
    private readonly VaultUriParser _parser;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<VaultConfig> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="VaultConfig"/> class.
    /// </summary>
    /// <param name="templateData">Template key/value data.</param>
    /// <param name="secretProvider">Secret provider.</param>
    /// <param name="secretCache">Secret cache.</param>
    /// <param name="parser">Vault URI parser.</param>
    /// <param name="loggerFactory">Logger factory.</param>
    public VaultConfig(
        IReadOnlyDictionary<string, JsonElement> templateData,
        IVaultSecretProvider secretProvider,
        ISecretCache secretCache,
        VaultUriParser parser,
        ILoggerFactory? loggerFactory)
    {
        _templateData = templateData ?? throw new ArgumentNullException(nameof(templateData));
        _secretProvider = secretProvider ?? throw new ArgumentNullException(nameof(secretProvider));
        _secretCache = secretCache ?? throw new ArgumentNullException(nameof(secretCache));
        _parser = parser ?? throw new ArgumentNullException(nameof(parser));

        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<VaultConfig>();
    }

    /// <inheritdoc/>
    public async Task<object?> GetValueAsync(string key, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(key))
        {
            throw new ArgumentException("key cannot be null or whitespace.", nameof(key));
        }

        if (!_templateData.TryGetValue(key, out var rawValue))
        {
            throw new KeyNotFoundException($"Key '{key}' was not found in template.");
        }

        if (rawValue.ValueKind == JsonValueKind.String)
        {
            var stringValue = rawValue.GetString() ?? string.Empty;
            if (stringValue.StartsWith("vault://", StringComparison.OrdinalIgnoreCase))
            {
                // Vault-backed secret: check cache first
                var reference = _parser.Parse(stringValue);
                var cacheKey = BuildSecretCacheKey(reference.VaultName, reference.SecretName);

                if (_secretCache.TryGet(cacheKey, out var cachedValue))
                {
                    _logger.LogDebug("Cache hit for vault secret '{SecretName}' in vault '{VaultName}'.", reference.SecretName, reference.VaultName);
                    return cachedValue;
                }

                // Cache miss: fetch from provider
                var secret = await _secretProvider.GetSecretAsync(reference.VaultName, reference.SecretName, cancellationToken).ConfigureAwait(false);

                // Cache with default TTL (or infinite if cache doesn't provide a default)
                _secretCache.Set(cacheKey, secret, ttl: TimeSpan.FromMinutes(5)); // Default 5-minute TTL

                // Return a fresh clone from the cache
                if (_secretCache.TryGet(cacheKey, out var freshCopy))
                {
                    return freshCopy;
                }

                // Fallback (shouldn't happen after Set, but be safe)
                return secret;
            }

            // Static string value
            _secretCache.SetStatic(cacheKey: $"static:{key}", stringValue);
            return stringValue;
        }

        // Handle non-string static values (int, bool, JSON object)
        var staticValue = (object?)(rawValue.ValueKind switch
        {
            JsonValueKind.Number => rawValue.TryGetInt64(out var intValue) ? intValue : rawValue.GetDouble(),
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.Object or JsonValueKind.Array => rawValue.Clone(),
            JsonValueKind.Null => null,
            _ => rawValue.Clone(),
        });

        _secretCache.SetStatic(cacheKey: $"static:{key}", staticValue);
        return staticValue;
    }

    /// <inheritdoc/>
    public async Task PrefetchAsync(IEnumerable<string> keys, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(keys);

        foreach (var key in keys)
        {
            _ = await GetValueAsync(key, cancellationToken).ConfigureAwait(false);
        }
    }

    private static string BuildSecretCacheKey(string vaultName, string secretName)
    {
        return $"{vaultName}/{secretName}";
    }
}
