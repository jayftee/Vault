// <copyright file="VaultConfigManager.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Collections.Concurrent;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

using Vault.Client.Interfaces;
using Vault.Client.Models;

namespace Vault.Client.Services;

/// <summary>
/// Singleton manager for vault-aware configuration templates.
/// </summary>
public sealed class VaultConfigManager : IVaultConfigManager
{
    private readonly ConcurrentDictionary<string, VaultConfig> _configs = new(StringComparer.OrdinalIgnoreCase);
    private readonly JsonTemplateLoader _templateLoader;
    private readonly IVaultSecretProvider _secretProvider;
    private readonly ISecretCache _secretCache;
    private readonly VaultUriParser _parser;
    private readonly VaultClientOptions _options;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<VaultConfigManager> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="VaultConfigManager"/> class.
    /// </summary>
    /// <param name="templateLoader">Template loader.</param>
    /// <param name="secretProvider">Secret provider.</param>
    /// <param name="secretCache">Secret cache.</param>
    /// <param name="parser">Vault URI parser.</param>
    /// <param name="options">Client options.</param>
    /// <param name="loggerFactory">Logger factory.</param>
    public VaultConfigManager(
        JsonTemplateLoader templateLoader,
        IVaultSecretProvider secretProvider,
        ISecretCache secretCache,
        VaultUriParser parser,
        IOptions<VaultClientOptions> options,
        ILoggerFactory? loggerFactory)
    {
        _templateLoader = templateLoader ?? throw new ArgumentNullException(nameof(templateLoader));
        _secretProvider = secretProvider ?? throw new ArgumentNullException(nameof(secretProvider));
        _secretCache = secretCache ?? throw new ArgumentNullException(nameof(secretCache));
        _parser = parser ?? throw new ArgumentNullException(nameof(parser));
        _options = (options ?? throw new ArgumentNullException(nameof(options))).Value;

        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<VaultConfigManager>();
    }

    /// <inheritdoc/>
    public IVaultConfig GetConfig(string configNameOrPath)
    {
        var resolvedPath = ResolvePath(configNameOrPath);
        var state = (
            TemplateLoader: _templateLoader,
            SecretProvider: _secretProvider,
            SecretCache: _secretCache,
            Parser: _parser,
            LoggerFactory: _loggerFactory);

        return _configs.GetOrAdd(
            resolvedPath,
            static (path, state) =>
            {
                var values = state.TemplateLoader.Load(path);
                return new VaultConfig(
                    values,
                    state.SecretProvider,
                    state.SecretCache,
                    state.Parser,
                    state.LoggerFactory);
            },
            state);
    }

    /// <inheritdoc/>
    public void ClearConfigCache(string? configNameOrPath = null)
    {
        if (string.IsNullOrWhiteSpace(configNameOrPath))
        {
            _configs.Clear();
            return;
        }

        var resolvedPath = ResolvePath(configNameOrPath);
        _configs.TryRemove(resolvedPath, out _);
        _logger.LogInformation("Removed config cache entry '{ConfigPath}'.", resolvedPath);
    }

    private string ResolvePath(string configNameOrPath)
    {
        if (string.IsNullOrWhiteSpace(configNameOrPath))
        {
            throw new ArgumentException("configNameOrPath cannot be null or whitespace.", nameof(configNameOrPath));
        }

        if (Path.IsPathRooted(configNameOrPath) || File.Exists(configNameOrPath))
        {
            return Path.GetFullPath(configNameOrPath);
        }

        return Path.GetFullPath(Path.Combine(_options.ConfigDirectory, configNameOrPath));
    }
}
