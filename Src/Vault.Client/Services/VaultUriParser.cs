// <copyright file="VaultUriParser.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using Vault.Client.Models;

namespace Vault.Client.Services;

/// <summary>
/// Parses vault URIs in the form: vault://vault-name/secret-name[/type].
/// The optional type segment is accepted but ignored for documentation purposes.
/// </summary>
public sealed class VaultUriParser
{
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<VaultUriParser> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="VaultUriParser"/> class.
    /// </summary>
    /// <param name="loggerFactory">Logger factory.</param>
    public VaultUriParser(ILoggerFactory? loggerFactory)
    {
        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<VaultUriParser>();
    }

    /// <summary>
    /// Parses a URI and returns a <see cref="VaultReference"/>.
    /// </summary>
    /// <param name="vaultUri">Vault URI in the form vault://vault-name/secret-name[/type].</param>
    /// <returns>The parsed reference with vault and secret names extracted.</returns>
    public VaultReference Parse(string vaultUri)
    {
        if (string.IsNullOrWhiteSpace(vaultUri))
        {
            throw new ArgumentException("vaultUri cannot be null or whitespace.", nameof(vaultUri));
        }

        const string Prefix = "vault://";
        if (!vaultUri.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Vault URI must start with 'vault://'.", nameof(vaultUri));
        }

        var content = vaultUri[Prefix.Length..];
        var parts = content.Split('/', StringSplitOptions.RemoveEmptyEntries);

        if (parts.Length is < 2 or > 3)
        {
            throw new FormatException($"Invalid vault URI format: '{vaultUri}'. Expected vault://vault-name/secret-name[/type].");
        }

        var vaultName = parts[0].Trim();
        var secretName = parts[1].Trim();

        if (vaultName.Length == 0 || secretName.Length == 0)
        {
            throw new FormatException($"Invalid vault URI format: '{vaultUri}'. Vault and secret names are required.");
        }

        _logger.LogDebug("Parsed vault URI for vault '{VaultName}', secret '{SecretName}'.", vaultName, secretName);

        return new VaultReference(vaultName, secretName);
    }
}
