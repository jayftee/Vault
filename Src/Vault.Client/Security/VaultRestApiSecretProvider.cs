// <copyright file="VaultRestApiSecretProvider.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Net;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

using Vault.Client.Interfaces;
using Vault.Client.Models;
using Vault.Common.Security;

namespace Vault.Client.Security;

/// <summary>
/// Vault.RestApi-backed secret provider using Windows integrated authentication.
/// Requests and handles secrets in application/octet-stream format.
/// </summary>
public sealed class VaultRestApiSecretProvider : IVaultSecretProvider, IDisposable
{
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<VaultRestApiSecretProvider> _logger;
    private readonly VaultClientOptions _options;
    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;

    /// <summary>
    /// Initializes a new instance of the <see cref="VaultRestApiSecretProvider"/> class.
    /// </summary>
    /// <param name="options">Client options.</param>
    /// <param name="loggerFactory">Logger factory.</param>
    public VaultRestApiSecretProvider(IOptions<VaultClientOptions> options, ILoggerFactory? loggerFactory)
        : this(options, loggerFactory, httpClient: null)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="VaultRestApiSecretProvider"/> class.
    /// </summary>
    /// <param name="options">Client options.</param>
    /// <param name="loggerFactory">Logger factory.</param>
    /// <param name="httpClient">Optional HTTP client, primarily for testing.</param>
    public VaultRestApiSecretProvider(IOptions<VaultClientOptions> options, ILoggerFactory? loggerFactory, HttpClient? httpClient)
    {
        ArgumentNullException.ThrowIfNull(options);

        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<VaultRestApiSecretProvider>();
        _options = options.Value;

        if (httpClient is not null)
        {
            _httpClient = httpClient;
            _ownsHttpClient = false;
            return;
        }

        var handler = new HttpClientHandler
        {
            UseDefaultCredentials = true,
            PreAuthenticate = true,
        };

        _httpClient = new HttpClient(handler, disposeHandler: true);
        _ownsHttpClient = true;
    }

    /// <inheritdoc/>
    public async Task<SelfDestructSecret> GetSecretAsync(string vaultName, string secretName, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(vaultName))
        {
            throw new ArgumentException("vaultName cannot be null or whitespace.", nameof(vaultName));
        }

        if (string.IsNullOrWhiteSpace(secretName))
        {
            throw new ArgumentException("secretName cannot be null or whitespace.", nameof(secretName));
        }

        var attempts = Math.Max(_options.RetryAttempts, 1);
        var endpoint = BuildSecretEndpoint(vaultName, secretName);

        for (var attempt = 1; attempt <= attempts; attempt++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, endpoint);

            // Request octet-stream format directly from the server
            request.Headers.Accept.ParseAdd("application/octet-stream");

            try
            {
                using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);

                if (response.IsSuccessStatusCode)
                {
                    // Read response stream directly into a pinned buffer
                    await using var responseStream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
                    var secretBytes = await ReadStreamToBytesAsync(responseStream, cancellationToken).ConfigureAwait(false);

                    // Wrap bytes in a born-pinned buffer and return as SelfDestructSecret
                    var buffer = new PinnedBuffer<byte>(secretBytes.Length);
                    secretBytes.CopyTo(buffer.Span);
                    buffer.Length = secretBytes.Length;

                    _logger.LogDebug("Retrieved secret '{SecretName}' from vault '{VaultName}' via octet-stream.", secretName, vaultName);

                    return new SelfDestructSecret(buffer);
                }

                if (IsTransient(response.StatusCode) && attempt < attempts)
                {
                    _logger.LogWarning(
                        "Transient Vault.RestApi response {StatusCode} for '{VaultName}/{SecretName}'. Retrying attempt {Attempt} of {MaxAttempts}.",
                        (int)response.StatusCode,
                        vaultName,
                        secretName,
                        attempt,
                        attempts);
                    await Task.Delay(TimeSpan.FromMilliseconds(200 * attempt), cancellationToken).ConfigureAwait(false);
                    continue;
                }

                // For errors, read payload as string only if needed (item 50)
                string errorPayload;
                try
                {
                    errorPayload = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                }
                catch
                {
                    errorPayload = "(unable to read error details)";
                }

                throw new HttpRequestException(
                    $"Vault.RestApi returned {(int)response.StatusCode} ({response.StatusCode}) for '{vaultName}/{secretName}'. Body: {errorPayload}",
                    null,
                    response.StatusCode);
            }
            catch (Exception ex) when (attempt < attempts && IsTransientException(ex))
            {
                _logger.LogWarning(
                    ex,
                    "Transient client failure for '{VaultName}/{SecretName}'. Retrying attempt {Attempt} of {MaxAttempts}.",
                    vaultName,
                    secretName,
                    attempt,
                    attempts);
                await Task.Delay(TimeSpan.FromMilliseconds(200 * attempt), cancellationToken).ConfigureAwait(false);
            }
        }

        throw new InvalidOperationException($"Unable to retrieve secret '{secretName}' from vault '{vaultName}' after {attempts} attempt(s).");
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }

    private static async Task<byte[]> ReadStreamToBytesAsync(Stream responseStream, CancellationToken cancellationToken)
    {
        using var ms = new MemoryStream();
        await responseStream.CopyToAsync(ms, cancellationToken).ConfigureAwait(false);
        return ms.ToArray();
    }

    private static bool IsTransient(HttpStatusCode statusCode)
    {
        return statusCode == HttpStatusCode.RequestTimeout
            || statusCode == (HttpStatusCode)429
            || (int)statusCode >= 500;
    }

    private static bool IsTransientException(Exception exception)
    {
        return exception is HttpRequestException or TaskCanceledException;
    }

    private string BuildSecretEndpoint(string vaultName, string secretName)
    {
        if (!Uri.TryCreate(_options.RestApiBaseUrl, UriKind.Absolute, out var baseUri))
        {
            throw new InvalidOperationException("VaultClient:RestApiBaseUrl must be an absolute URI.");
        }

        var escapedVaultName = Uri.EscapeDataString(vaultName);
        var escapedSecretName = Uri.EscapeDataString(secretName);
        var normalizedBasePath = baseUri.AbsolutePath.TrimEnd('/');
        var routePath = $"{normalizedBasePath}/api/v1/vaults/{escapedVaultName}/secrets/{escapedSecretName}";

        return new UriBuilder(baseUri)
        {
            Path = routePath,
            Query = string.Empty,
            Fragment = string.Empty,
        }.Uri.ToString();
    }
}
