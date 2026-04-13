// <copyright file="SecretOctetStreamResult.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Microsoft.AspNetCore.Http;
using Vault.Core.Models;

namespace Vault.RestApi;

/// <summary>
/// A custom <see cref="IResult"/> that writes the raw secret bytes directly to the HTTP
/// response body as <c>application/octet-stream</c> without any JSON wrapping and without
/// ever materialising the secret value as a CLR <see langword="string"/>.
/// <para>
/// The <see cref="SecretDisposableResponse.PlaintextValue"/> bytes are written straight to
/// the response <see cref="System.IO.Pipelines.PipeWriter"/> via <c>ConsumeBytes</c>.
/// The pinned buffer is zeroed by
/// <see cref="Vault.Common.Security.SelfDestructSecret.ConsumeBytes"/> on callback return
/// and the <see cref="SecretDisposableResponse"/> is disposed before this method returns.
/// </para>
/// </summary>
/// <remarks>
/// Implements <see cref="IStatusCodeHttpResult"/> so that unit-test assertions using
/// <c>Assert.IsAssignableFrom&lt;IStatusCodeHttpResult&gt;(result)</c> continue to work.
/// </remarks>
internal sealed class SecretOctetStreamResult : IResult, IStatusCodeHttpResult
{
    private readonly SecretDisposableResponse _response;

    /// <summary>
    /// Initializes a new instance of the <see cref="SecretOctetStreamResult"/> class.
    /// </summary>
    /// <param name="response">The disposable secret response to stream.</param>
    public SecretOctetStreamResult(SecretDisposableResponse response)
    {
        _response = response;
    }

    /// <inheritdoc/>
    public int? StatusCode => StatusCodes.Status200OK;

    /// <inheritdoc/>
    public async Task ExecuteAsync(HttpContext httpContext)
    {
        httpContext.Response.ContentType = "application/octet-stream";
        httpContext.Response.StatusCode = StatusCodes.Status200OK;
        httpContext.Response.Headers.ETag = _response.ETag;

        // Dispose the response after writing so the pinned buffer is eagerly zeroed even
        // if ConsumeBytes already zeroed it — belt-and-suspenders hygiene.
        using (_response)
        {
            _response.PlaintextValue.ConsumeBytes(bytes =>
            {
                // Write raw bytes directly to the response pipe via GetSpan/Advance — no allocations.
                var destination = httpContext.Response.BodyWriter.GetSpan(bytes.Length);
                bytes.CopyTo(destination);
                httpContext.Response.BodyWriter.Advance(bytes.Length);
            });

            await httpContext.Response.BodyWriter.FlushAsync();
        }
    }
}
