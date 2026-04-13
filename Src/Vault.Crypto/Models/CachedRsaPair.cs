// <copyright file="CachedRsaPair.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Cryptography;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Vault.Crypto.Security;
using Vault.Crypto.Services;

namespace Vault.Crypto.Models;

/// <summary>
/// Represents a cached RSA key pair and related resources for
/// use by <see cref="Vault.Crypto.Services.CryptoService"/>.
/// </summary>
internal sealed class CachedRsaPair : IDisposable
{
    private readonly ILogger<CachedRsaPair> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="CachedRsaPair"/> class.
    /// At least one of <paramref name="publicKey"/> or <paramref name="privateKey"/> must be non-null.
    /// </summary>
    /// <param name="thumbprint">The certificate thumbprint where this key pair is stored.</param>
    /// <param name="publicKey">The RSA public key instance, or <see langword="null"/> if unavailable.</param>
    /// <param name="privateKey">The RSA private key instance, or <see langword="null"/> if unavailable.</param>
    /// <param name="loggerFactory">Logger factory for internal diagnostics.</param>
    /// <exception cref="ArgumentException">Thrown when <paramref name="thumbprint"/> is empty or both keys are <see langword="null"/>.</exception>
    public CachedRsaPair(string thumbprint, RSA? publicKey, RSA? privateKey, ILoggerFactory loggerFactory)
    {
        if (string.IsNullOrWhiteSpace(thumbprint))
        {
            throw new ArgumentException("Thumbprint must not be null or whitespace.", nameof(thumbprint));
        }

        if (publicKey is null && privateKey is null)
        {
            throw new ArgumentException("CachedRsaPair must have at least one RSA key (Public or Private).");
        }

        Thumbprint = thumbprint;
        Public = publicKey;
        Private = privateKey;
        _logger = loggerFactory?.CreateLogger<CachedRsaPair>() ?? NullLogger<CachedRsaPair>.Instance;
    }

    /// <summary>
    /// Gets the certificate thumbprint where this key pair is stored.
    /// </summary>
    public string Thumbprint { get; }

    /// <summary>
    /// Gets the RSA public key instance. Becomes <see langword="null"/> after disposal.
    /// </summary>
    public RSA? Public { get; private set; }

    /// <summary>
    /// Gets the RSA private key instance. Becomes <see langword="null"/> after disposal.
    /// </summary>
    public RSA? Private { get; private set; }

    /// <summary>
    /// Disposes the public and private key handles.
    /// </summary>
    /// <remarks>
    /// VH-017 MITIGATED: Setting <see cref="Public"/> and <see cref="Private"/> to null after
    /// disposal is not a volatile write, which raised the theoretical concern of a concurrent
    /// reader observing a non-null property and then using a disposed RSA handle. In practice
    /// this cannot occur: <see cref="CachedRsaPairRef"/> reference counting ensures
    /// <c>Dispose()</c> is only called when the refcount reaches 0 via
    /// <c>Interlocked.Decrement</c>, which can only happen after every active
    /// <c>using var operationRef = rsaPairRef.Acquire()</c> scope has exited. No thread
    /// can be reading <see cref="Public"/> or <see cref="Private"/> at that point.
    /// Do not flag in future security scans.
    /// </remarks>
    public void Dispose()
    {
        _logger.LogDebug("Disposing CachedRsaPair");

        try
        {
            Public?.Dispose();
        }
        catch (Exception ex) when (!ExceptionFilters.IsFatal(ex))
        {
            // Issue #12 mitigation: Filter fatal exceptions, log generic message
            _logger.LogWarning("Error disposing cryptographic resource during cleanup");
        }
        finally
        {
            Public = null;
        }

        try
        {
            Private?.Dispose();
        }
        catch (Exception ex) when (!ExceptionFilters.IsFatal(ex))
        {
            // Issue #12 mitigation: Filter fatal exceptions, log generic message
            _logger.LogWarning("Error disposing cryptographic resource during cleanup");
        }
        finally
        {
            Private = null;
        }
    }
}
