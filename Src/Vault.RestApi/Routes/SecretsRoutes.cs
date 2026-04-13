// <copyright file="SecretsRoutes.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Threading;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace Vault.RestApi;

/// <summary>
/// Defines secret-related API routes.
/// </summary>
public static class SecretsRoutes
{
    /// <summary>
    /// Maps all secret endpoints under the vault-scoped route group.
    /// </summary>
    /// <param name="app">The web application instance.</param>
    public static void MapSecretRoutes(this WebApplication app)
    {
        var group = app.MapGroup($"{ApiConstants.RoutePrefix}/vaults/{{vaultName}}/secrets")
            .WithTags("Secrets");

        // List secrets
        group.MapGet(string.Empty, async (
            Handlers.ListSecretsHandler handler,
            HttpContext httpContext,
            string vaultName,
            int? limit,
            int? offset,
            string? nameFilter,
            bool? showDeleted,
            CancellationToken cancellationToken) =>
        {
            return await handler.Handle(httpContext, vaultName, limit, offset, nameFilter, showDeleted, cancellationToken);
        })
        .WithName("ListSecrets")
        .WithSummary("List secrets in a vault")
        .WithDescription("Retrieves a paginated list of secrets for the specified vault with optional filtering.")
        .Produces<object>(StatusCodes.Status200OK)
        .Produces<object>(StatusCodes.Status400BadRequest)
        .Produces(StatusCodes.Status500InternalServerError);

        // Create secret
        group.MapPost(string.Empty, async (
            Handlers.CreateSecretHandler handler,
            HttpContext httpContext,
            string vaultName,
            Vault.RestApi.Dto.CreateSecretRequest request,
            CancellationToken cancellationToken) =>
        {
            return await handler.Handle(httpContext, vaultName, request, cancellationToken);
        })
        .WithName("CreateSecret")
        .WithSummary("Create a new secret")
        .WithDescription("Creates a new secret in the specified vault.")
        .Produces<object>(StatusCodes.Status201Created)
        .Produces<object>(StatusCodes.Status400BadRequest)
        .Produces<object>(StatusCodes.Status403Forbidden)
        .Produces(StatusCodes.Status500InternalServerError);

        // Get secret
        group.MapGet("/{name}", async (
            Handlers.GetSecretHandler handler,
            HttpContext httpContext,
            string vaultName,
            string name,
            HttpRequest httpRequest,
            CancellationToken cancellationToken) =>
        {
            var acceptHeader = httpRequest.Headers.Accept.ToString();
            return await handler.Handle(httpContext, vaultName, name, acceptHeader, cancellationToken);
        })
        .WithName("GetSecret")
        .WithSummary("Get a secret by name")
        .WithDescription("Retrieves the value and metadata for a specific secret. Supports Accept: application/json (default) and Accept: application/octet-stream.")
        .Produces<object>(StatusCodes.Status200OK)
        .Produces(StatusCodes.Status406NotAcceptable)
        .Produces<object>(StatusCodes.Status404NotFound)
        .Produces<object>(StatusCodes.Status403Forbidden)
        .Produces(StatusCodes.Status500InternalServerError);

        // Update / rotate secret
        group.MapPut("/{name}", async (
            Handlers.UpdateSecretHandler handler,
            HttpContext httpContext,
            string vaultName,
            string name,
            Vault.RestApi.Dto.UpdateSecretRequest request,
            HttpRequest httpRequest,
            CancellationToken cancellationToken) =>
        {
            var ifMatch = httpRequest.Headers.ContainsKey("If-Match") ? httpRequest.Headers["If-Match"].ToString() : null;
            return await handler.Handle(httpContext, vaultName, name, request, ifMatch, cancellationToken);
        })
        .WithName("UpdateSecret")
        .WithSummary("Update a secret")
        .WithDescription("Updates the value or metadata of an existing secret. Requires If-Match header for concurrency control.")
        .Produces<object>(StatusCodes.Status200OK)
        .Produces<object>(StatusCodes.Status400BadRequest)
        .Produces<object>(StatusCodes.Status404NotFound)
        .Produces<object>(StatusCodes.Status409Conflict)
        .Produces(StatusCodes.Status500InternalServerError);

        // Delete secret
        group.MapDelete("/{name}", async (
            Handlers.DeleteSecretHandler handler,
            HttpContext httpContext,
            string vaultName,
            string name,
            HttpRequest httpRequest,
            CancellationToken cancellationToken) =>
        {
            var ifMatch = httpRequest.Headers.ContainsKey("If-Match") ? httpRequest.Headers["If-Match"].ToString() : null;
            return await handler.Handle(httpContext, vaultName, name, ifMatch, cancellationToken);
        })
        .WithName("DeleteSecret")
        .WithSummary("Delete a secret")
        .WithDescription("Soft-deletes a secret. Requires If-Match header for concurrency control.")
        .Produces(StatusCodes.Status204NoContent)
        .Produces<object>(StatusCodes.Status404NotFound)
        .Produces<object>(StatusCodes.Status409Conflict)
        .Produces(StatusCodes.Status500InternalServerError);

        // Restore secret
        group.MapPost("/{name}/restore", async (
            Handlers.RestoreSecretHandler handler,
            HttpContext httpContext,
            string vaultName,
            string name,
            CancellationToken cancellationToken) =>
        {
            return await handler.Handle(httpContext, vaultName, name, cancellationToken);
        })
        .WithName("RestoreSecret")
        .WithSummary("Restore a deleted secret")
        .WithDescription("Restores a previously soft-deleted secret.")
        .Produces<object>(StatusCodes.Status200OK)
        .Produces<object>(StatusCodes.Status404NotFound)
        .Produces(StatusCodes.Status500InternalServerError);
    }
}
