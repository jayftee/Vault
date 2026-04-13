// <copyright file="SecretJsonResult.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Text.Json;

using Microsoft.AspNetCore.Http;
using Vault.Core.Models;

namespace Vault.RestApi;

/// <summary>
/// A custom <see cref="IResult"/> that writes a get-secret JSON response directly to the
/// HTTP response pipe via <see cref="Utf8JsonWriter"/> without ever materialising the
/// plaintext secret value as a CLR <see langword="string"/>.
/// <para>
/// The <see cref="SecretDisposableResponse.PlaintextValue"/> bytes are written using
/// <see cref="Utf8JsonWriter.WriteString(string, ReadOnlySpan{byte})"/>, which encodes
/// the raw UTF-8 bytes straight into the pipe buffer.  No managed string allocation occurs
/// at any point in the chain. The pinned buffer is zeroed by
/// <see cref="Vault.Common.Security.SelfDestructSecret.ConsumeBytes"/> on callback return
/// and the <see cref="SecretDisposableResponse"/> is disposed before this method returns.
/// </para>
/// </summary>
/// <remarks>
/// Implements <see cref="IStatusCodeHttpResult"/> so that unit-test assertions using
/// <c>Assert.IsAssignableFrom&lt;IStatusCodeHttpResult&gt;(result)</c> continue to work.
/// </remarks>
internal sealed class SecretJsonResult : IResult, IStatusCodeHttpResult
{
    private readonly SecretDisposableResponse _response;

    /// <summary>
    /// Initializes a new instance of the <see cref="SecretJsonResult"/> class.
    /// </summary>
    /// <param name="response">The response as JSON.</param>
    public SecretJsonResult(SecretDisposableResponse response)
    {
        _response = response;
    }

    /// <inheritdoc/>
    public int? StatusCode => StatusCodes.Status200OK;

    /// <inheritdoc/>
    public async Task ExecuteAsync(HttpContext httpContext)
    {
        httpContext.Response.ContentType = "application/json; charset=utf-8";
        httpContext.Response.StatusCode = StatusCodes.Status200OK;
        httpContext.Response.Headers.ETag = _response.ETag;

        // Dispose the response after writing so the pinned buffer is eagerly zeroed even
        // if ConsumeBytes already zeroed it — belt-and-suspenders hygiene.
        using (_response)
        {
            await using var writer = new Utf8JsonWriter(httpContext.Response.BodyWriter);

            writer.WriteStartObject();
            writer.WriteString("name", _response.Name);

            // WriteString(string, ReadOnlySpan<byte>) encodes the UTF-8 span directly into
            // the PipeWriter output — no CLR string is allocated at any point.
            _response.PlaintextValue.ConsumeBytes(
                bytes => writer.WriteString("value", bytes));

            writer.WriteString("createdAt", _response.CreatedAt.ToString("O"));
            writer.WriteString("lastUpdatedAt", _response.LastUpdatedAt.ToString("O"));
            writer.WriteEndObject();

            await writer.FlushAsync();
        }
    }
}
