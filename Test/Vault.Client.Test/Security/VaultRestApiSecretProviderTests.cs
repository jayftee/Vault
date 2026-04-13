// <copyright file="VaultRestApiSecretProviderTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Net;
using System.Net.Mime;
using System.Text;

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

using Vault.Client.Models;
using Vault.Client.Security;
using Vault.Common.Security;

namespace Vault.Client.Test.Security;

/// <summary>
/// Tests Vault.RestApi-backed secret provider behavior for octet-stream responses.
/// </summary>
public sealed class VaultRestApiSecretProviderTests
{
    /// <summary>
    /// Verifies successful octet-stream responses are returned as SelfDestructSecret.
    /// </summary>
    /// <returns>A task representing the asynchronous test.</returns>
    [Fact]
    public async Task GetSecretAsync_Success_ReturnsSelfDestructSecret()
    {
        var handler = new StubHttpMessageHandler((request, _) =>
        {
            // Verify that Accept header requests octet-stream
            var acceptValue = request.Headers.Accept.FirstOrDefault()?.MediaType;
            Assert.Equal(MediaTypeNames.Application.Octet, acceptValue);

            var bytes = Encoding.UTF8.GetBytes("hello");
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(bytes),
            });
        });

        using var client = new HttpClient(handler);
        var provider = BuildProvider(client);

        using var secret = await provider.GetSecretAsync("payments-prod", "db-password");

        string? readValue = null;
        secret.ConsumeBytes(bytes => readValue = Encoding.UTF8.GetString(bytes));

        Assert.Equal("hello", readValue);
    }

    /// <summary>
    /// Verifies transient server errors are retried.
    /// </summary>
    /// <returns>A task representing the asynchronous test.</returns>
    [Fact]
    public async Task GetSecretAsync_TransientFailure_RetriesAndSucceeds()
    {
        var calls = 0;
        var handler = new StubHttpMessageHandler((_, _) =>
        {
            calls++;

            if (calls == 1)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.InternalServerError)
                {
                    Content = new StringContent("{\"error\":\"temporary\"}"),
                });
            }

            var bytes = Encoding.UTF8.GetBytes("secret");
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(bytes),
            });
        });

        using var client = new HttpClient(handler);
        var provider = BuildProvider(client, retryAttempts: 2);

        using var secret = await provider.GetSecretAsync("payments-prod", "db-password");

        Assert.Equal(2, calls);

        string? readValue = null;
        secret.ConsumeBytes(bytes => readValue = Encoding.UTF8.GetString(bytes));

        Assert.Equal("secret", readValue);
    }

    /// <summary>
    /// Verifies non-transient failures are surfaced to callers.
    /// </summary>
    /// <returns>A task representing the asynchronous test.</returns>
    [Fact]
    public async Task GetSecretAsync_NonTransientFailure_Throws()
    {
        var handler = new StubHttpMessageHandler((_, _) =>
        {
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden)
            {
                Content = new StringContent("{\"error\":\"forbidden\"}"),
            });
        });

        using var client = new HttpClient(handler);
        var provider = BuildProvider(client, retryAttempts: 3);

        var action = () => provider.GetSecretAsync("payments-prod", "db-password");

        await Assert.ThrowsAsync<HttpRequestException>(action);
    }

    private static VaultRestApiSecretProvider BuildProvider(HttpClient client, int retryAttempts = 3)
    {
        var options = Options.Create(new VaultClientOptions
        {
            RestApiBaseUrl = "https://vault.internal",
            RetryAttempts = retryAttempts,
        });

        return new VaultRestApiSecretProvider(options, NullLoggerFactory.Instance, client);
    }

    private sealed class StubHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler;

        public StubHttpMessageHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler)
        {
            this.handler = handler;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            return this.handler(request, cancellationToken);
        }
    }
}
