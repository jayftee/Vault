using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Vault.Common.Security;
using Vault.Core.Contracts;
using Vault.Core.Models;
using Vault.RestApi.Dto;

namespace Vault.RestApi.Test;

public class SecretsEndpointsTests
{
    private const string VaultName = "my-vault123";

    [Fact]
    public async Task ListSecrets_WithNoQueryParams_UsesDefaultsAndReturnsOk()
    {
        var fakeService = new FakeSecretsService();

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var response = await client.GetAsync($"/api/v1/vaults/{VaultName}/secrets");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(50, fakeService.LastListRequest!.Limit);
        Assert.Equal(0, fakeService.LastListRequest.Offset);
        Assert.False(fakeService.LastListRequest.ShowDeleted);
        Assert.Null(fakeService.LastListRequest.NameFilter);
    }

    [Fact]
    public async Task ListSecrets_ForwardsNameFilterAndShowDeletedToService()
    {
        var fakeService = new FakeSecretsService();

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var response = await client.GetAsync($"/api/v1/vaults/{VaultName}/secrets?nameFilter=api&showDeleted=true&limit=5&offset=10");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("api", fakeService.LastListRequest!.NameFilter);
        Assert.True(fakeService.LastListRequest.ShowDeleted);
        Assert.Equal(5, fakeService.LastListRequest.Limit);
        Assert.Equal(10, fakeService.LastListRequest.Offset);
    }

    [Fact]
    public async Task ListSecrets_ReturnsOk_AndUsesBusinessService()
    {
        var fakeService = new FakeSecretsService
        {
            ListResult = BusinessResult<ListSecretsResponse>.Success(
                new ListSecretsResponse([new SecretListItem("db-password", DateTime.UtcNow, DateTime.UtcNow, false)], 10, 0, 1)),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var response = await client.GetAsync($"/api/v1/vaults/{VaultName}/secrets?limit=10&offset=0");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(VaultName, fakeService.LastVaultName);
        Assert.NotNull(fakeService.LastListRequest);
        Assert.Equal(10, fakeService.LastListRequest!.Limit);
    }

    [Fact]
    public async Task CreateSecret_ReturnsCreated_AndSetsEtag()
    {
        var fakeService = new FakeSecretsService
        {
            CreateResult = BusinessResult<CreateSecretResponse>.Success(
                new CreateSecretResponse("db-password", DateTime.UtcNow, DateTime.UtcNow, "W/\"AQID\"")),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var request = new CreateSecretRequest
        {
            Name = "db-password",
            Value = "plaintext",
            ReaderGroup = "Readers",
        };

        var response = await client.PostAsJsonAsync($"/api/v1/vaults/{VaultName}/secrets", request);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.NotNull(response.Headers.ETag);
        Assert.True(response.Headers.ETag!.IsWeak);
        Assert.Equal("\"AQID\"", response.Headers.ETag.Tag);
    }

    [Fact]
    public async Task UpdateSecret_WhenForbidden_ReturnsForbidden()
    {
        var fakeService = new FakeSecretsService
        {
            UpdateResult = BusinessResult<UpdateSecretResponse>.Failure("authorization.forbidden", "Forbidden", 403),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        using var httpRequest = new HttpRequestMessage(HttpMethod.Put, $"/api/v1/vaults/{VaultName}/secrets/db-password")
        {
            Content = JsonContent.Create(new UpdateSecretRequest { Value = "new-value" }),
        };
        httpRequest.Headers.TryAddWithoutValidation("If-Match", "W/\"AQID\"");

        var response = await client.SendAsync(httpRequest);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task UpdateSecret_WithoutIfMatch_ReturnsBadRequest()
    {
        var fakeService = new FakeSecretsService();

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var request = new UpdateSecretRequest
        {
            Value = "new-value",
        };

        var response = await client.PutAsJsonAsync($"/api/v1/vaults/{VaultName}/secrets/db-password", request);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task UpdateSecret_WithIfMatch_CallsBusinessService_AndReturnsOk()
    {
        var fakeService = new FakeSecretsService();

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var request = new UpdateSecretRequest
        {
            Value = "new-value",
        };

        using var httpRequest = new HttpRequestMessage(HttpMethod.Put, $"/api/v1/vaults/{VaultName}/secrets/db-password")
        {
            Content = JsonContent.Create(request),
        };
        httpRequest.Headers.TryAddWithoutValidation("If-Match", "W/\"AQID\"");

        var response = await client.SendAsync(httpRequest);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(VaultName, fakeService.LastUpdateVaultName);
        Assert.Equal("db-password", fakeService.LastUpdateSecretName);
        Assert.Equal("W/\"AQID\"", fakeService.LastIfMatch);
        Assert.NotNull(fakeService.LastUpdateCommand);
        Assert.Equal("new-value", fakeService.LastUpdateCommand!.Value);
    }

    [Fact]
    public async Task DeleteSecret_WithIfMatch_CallsBusinessService_AndReturnsNoContent()
    {
        var fakeService = new FakeSecretsService();

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        using var httpRequest = new HttpRequestMessage(HttpMethod.Delete, $"/api/v1/vaults/{VaultName}/secrets/db-password");
        httpRequest.Headers.TryAddWithoutValidation("If-Match", "W/\"AQID\"");

        var response = await client.SendAsync(httpRequest);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal(VaultName, fakeService.LastDeleteVaultName);
        Assert.Equal("db-password", fakeService.LastDeleteSecretName);
        Assert.Equal("W/\"AQID\"", fakeService.LastDeleteIfMatch);
    }

    [Fact]
    public async Task RestoreSecret_CallsBusinessService_AndReturnsOk()
    {
        var fakeService = new FakeSecretsService();

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var response = await client.PostAsync($"/api/v1/vaults/{VaultName}/secrets/db-password/restore", content: null);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(VaultName, fakeService.LastRestoreVaultName);
        Assert.Equal("db-password", fakeService.LastRestoreSecretName);
    }

    [Fact]
    public async Task GetSecret_WhenForbidden_ReturnsForbidden()
    {
        var fakeService = new FakeSecretsService
        {
            GetResult = BusinessResult<SecretDisposableResponse>.Failure("authorization.forbidden", "Forbidden", 403),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var response = await client.GetAsync($"/api/v1/vaults/{VaultName}/secrets/db-password");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task GetSecret_ReturnsOk_WithEtagAndBody()
    {
        var fakeService = new FakeSecretsService
        {
            GetResult = MakeGetResult("db-password", "s3cret", "W/\"AQID\""),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var response = await client.GetAsync($"/api/v1/vaults/{VaultName}/secrets/db-password");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.NotNull(response.Headers.ETag);
        Assert.Equal("\"AQID\"", response.Headers.ETag!.Tag);

        // Verify the body contains the correct JSON fields — plaintext written without string allocation
        var body = await response.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(body);
        Assert.Equal("db-password", doc.RootElement.GetProperty("name").GetString());
        Assert.Equal("s3cret", doc.RootElement.GetProperty("value").GetString());
    }

    [Fact]
    public async Task GetSecret_WhenNotFound_ReturnsNotFound()
    {
        var fakeService = new FakeSecretsService
        {
            GetResult = BusinessResult<SecretDisposableResponse>.Failure("secret.not_found", "Not found", 404),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var response = await client.GetAsync($"/api/v1/vaults/{VaultName}/secrets/db-password");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task GetSecret_WhenUnauthorized_ReturnsUnauthorized()
    {
        var fakeService = new FakeSecretsService
        {
            GetResult = BusinessResult<SecretDisposableResponse>.Failure("auth.required", "Authentication required", 401),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var response = await client.GetAsync($"/api/v1/vaults/{VaultName}/secrets/db-password");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task GetSecret_WhenUnexpectedError_ReturnsInternalServerError()
    {
        var fakeService = new FakeSecretsService
        {
            GetResult = BusinessResult<SecretDisposableResponse>.Failure("internal", "Service unavailable", 503),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var response = await client.GetAsync($"/api/v1/vaults/{VaultName}/secrets/db-password");

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
    }

    [Fact]
    public async Task GetSecret_WithAcceptJson_ReturnsJsonFormat()
    {
        var fakeService = new FakeSecretsService
        {
            GetResult = MakeGetResult("db-password", "s3cret", "W/\"AQID\""),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        using var request = new HttpRequestMessage(HttpMethod.Get, $"/api/v1/vaults/{VaultName}/secrets/db-password");
        request.Headers.Accept.Clear();
        request.Headers.Accept.ParseAdd("application/json");

        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/json; charset=utf-8", response.Content.Headers.ContentType?.ToString());
        Assert.NotNull(response.Headers.ETag);

        var body = await response.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(body);
        Assert.Equal("db-password", doc.RootElement.GetProperty("name").GetString());
        Assert.Equal("s3cret", doc.RootElement.GetProperty("value").GetString());
    }

    [Fact]
    public async Task GetSecret_WithAcceptOctetStream_ReturnsBinaryFormat()
    {
        const string secretValue = "binary-s3cret";
        var fakeService = new FakeSecretsService
        {
            GetResult = MakeGetResult("db-password", secretValue, "W/\"AQID\""),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        using var request = new HttpRequestMessage(HttpMethod.Get, $"/api/v1/vaults/{VaultName}/secrets/db-password");
        request.Headers.Accept.Clear();
        request.Headers.Accept.ParseAdd("application/octet-stream");

        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/octet-stream", response.Content.Headers.ContentType?.ToString());
        Assert.NotNull(response.Headers.ETag);
        Assert.Equal("\"AQID\"", response.Headers.ETag!.Tag);

        var bytes = await response.Content.ReadAsByteArrayAsync();
        var readValue = Encoding.UTF8.GetString(bytes);
        Assert.Equal(secretValue, readValue);
    }

    [Fact]
    public async Task GetSecret_WithNoAccept_DefaultsToJsonFormat()
    {
        var fakeService = new FakeSecretsService
        {
            GetResult = MakeGetResult("db-password", "default-s3cret", "W/\"AQID\""),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        using var request = new HttpRequestMessage(HttpMethod.Get, $"/api/v1/vaults/{VaultName}/secrets/db-password");
        request.Headers.Accept.Clear(); // No Accept header

        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/json; charset=utf-8", response.Content.Headers.ContentType?.ToString());

        var body = await response.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(body);
        Assert.Equal("db-password", doc.RootElement.GetProperty("name").GetString());
        Assert.Equal("default-s3cret", doc.RootElement.GetProperty("value").GetString());
    }

    [Fact]
    public async Task GetSecret_WithAcceptWildcard_DefaultsToJsonFormat()
    {
        var fakeService = new FakeSecretsService
        {
            GetResult = MakeGetResult("db-password", "wildcard-s3cret", "W/\"AQID\""),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        using var request = new HttpRequestMessage(HttpMethod.Get, $"/api/v1/vaults/{VaultName}/secrets/db-password");
        request.Headers.Accept.Clear();
        request.Headers.Accept.ParseAdd("*/*");

        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/json; charset=utf-8", response.Content.Headers.ContentType?.ToString());
    }

    [Fact]
    public async Task GetSecret_WithUnsupportedAccept_Returns406NotAcceptable()
    {
        var fakeService = new FakeSecretsService();

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        using var request = new HttpRequestMessage(HttpMethod.Get, $"/api/v1/vaults/{VaultName}/secrets/db-password");
        request.Headers.Accept.Clear();
        request.Headers.Accept.ParseAdd("text/xml");

        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.NotAcceptable, response.StatusCode);
    }

    [Fact]
    public async Task ListSecrets_WithZeroLimit_ReturnsBadRequest()
    {
        using var factory = new SecretsApiFactory(new FakeSecretsService());
        using var client = factory.CreateClient();

        var response = await client.GetAsync($"/api/v1/vaults/{VaultName}/secrets?limit=0");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task ListSecrets_WithNegativeOffset_ReturnsBadRequest()
    {
        using var factory = new SecretsApiFactory(new FakeSecretsService());
        using var client = factory.CreateClient();

        var response = await client.GetAsync($"/api/v1/vaults/{VaultName}/secrets?limit=10&offset=-1");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task ListSecrets_WhenBusinessFails_ReturnsStatusCode()
    {
        var fakeService = new FakeSecretsService
        {
            ListResult = BusinessResult<ListSecretsResponse>.Failure("vault.not_found", "Not found", 404),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var response = await client.GetAsync($"/api/v1/vaults/{VaultName}/secrets");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // SA-014 — Security headers present on every response
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task ApiResponses_IncludeAllSecurityHeaders()
    {
        using var factory = new SecretsApiFactory(new FakeSecretsService());
        using var client = factory.CreateClient();

        var response = await client.GetAsync($"/api/v1/vaults/{VaultName}/secrets");

        Assert.True(response.Headers.Contains("Strict-Transport-Security"), "Missing Strict-Transport-Security");
        Assert.True(response.Headers.TryGetValues("X-Content-Type-Options", out var xctValues) && xctValues.Any(v => v == "nosniff"), "Missing X-Content-Type-Options: nosniff");
        Assert.True(response.Headers.TryGetValues("X-Frame-Options", out var xfoValues) && xfoValues.Any(v => v == "DENY"), "Missing X-Frame-Options: DENY");
        Assert.True(response.Headers.TryGetValues("Cache-Control", out var ccValues) && ccValues.Any(v => v == "no-store"), "Missing Cache-Control: no-store on API route");
    }

    [Fact]
    public async Task CreateSecret_WithBlankName_ReturnsBadRequest()
    {
        using var factory = new SecretsApiFactory(new FakeSecretsService());
        using var client = factory.CreateClient();

        var request = new CreateSecretRequest { Name = "", Value = "value" };
        var response = await client.PostAsJsonAsync($"/api/v1/vaults/{VaultName}/secrets", request);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task CreateSecret_WithBlankValue_ReturnsBadRequest()
    {
        using var factory = new SecretsApiFactory(new FakeSecretsService());
        using var client = factory.CreateClient();

        var request = new CreateSecretRequest { Name = "db-password", Value = " " };
        var response = await client.PostAsJsonAsync($"/api/v1/vaults/{VaultName}/secrets", request);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task CreateSecret_WithOversizedValue_ReturnsBadRequest()
    {
        using var factory = new SecretsApiFactory(new FakeSecretsService());
        using var client = factory.CreateClient();

        var request = new CreateSecretRequest { Name = "db-password", Value = new string('x', 128 * 1024 + 1) };
        var response = await client.PostAsJsonAsync($"/api/v1/vaults/{VaultName}/secrets", request);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task CreateSecret_WhenForbidden_ReturnsForbidden()
    {
        var fakeService = new FakeSecretsService
        {
            CreateResult = BusinessResult<CreateSecretResponse>.Failure("authorization.forbidden", "Forbidden", 403),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var request = new CreateSecretRequest { Name = "db-password", Value = "plaintext" };
        var response = await client.PostAsJsonAsync($"/api/v1/vaults/{VaultName}/secrets", request);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task CreateSecret_WhenVaultNotFound_ReturnsNotFound()
    {
        var fakeService = new FakeSecretsService
        {
            CreateResult = BusinessResult<CreateSecretResponse>.Failure("vault.not_found", "Not found", 404),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var request = new CreateSecretRequest { Name = "db-password", Value = "plaintext" };
        var response = await client.PostAsJsonAsync($"/api/v1/vaults/{VaultName}/secrets", request);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task CreateSecret_WhenConflict_ReturnsConflict()
    {
        var fakeService = new FakeSecretsService
        {
            CreateResult = BusinessResult<CreateSecretResponse>.Failure("secret.conflict", "ETag mismatch", 409),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var request = new CreateSecretRequest { Name = "db-password", Value = "value" };
        var response = await client.PostAsJsonAsync($"/api/v1/vaults/{VaultName}/secrets", request);

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
    }

    [Fact]
    public async Task UpdateSecret_WithNoFieldsSupplied_ReturnsBadRequest()
    {
        using var factory = new SecretsApiFactory(new FakeSecretsService());
        using var client = factory.CreateClient();

        using var httpRequest = new HttpRequestMessage(HttpMethod.Put, $"/api/v1/vaults/{VaultName}/secrets/db-password")
        {
            Content = JsonContent.Create(new UpdateSecretRequest()),
        };
        httpRequest.Headers.TryAddWithoutValidation("If-Match", "W/\"AQID\"");

        var response = await client.SendAsync(httpRequest);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task UpdateSecret_WithOversizedValue_ReturnsBadRequest()
    {
        using var factory = new SecretsApiFactory(new FakeSecretsService());
        using var client = factory.CreateClient();

        using var httpRequest = new HttpRequestMessage(HttpMethod.Put, $"/api/v1/vaults/{VaultName}/secrets/db-password")
        {
            Content = JsonContent.Create(new UpdateSecretRequest { Value = new string('x', 128 * 1024 + 1) }),
        };
        httpRequest.Headers.TryAddWithoutValidation("If-Match", "W/\"AQID\"");

        var response = await client.SendAsync(httpRequest);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task UpdateSecret_WhenNotFound_ReturnsNotFound()
    {
        var fakeService = new FakeSecretsService
        {
            UpdateResult = BusinessResult<UpdateSecretResponse>.Failure("secret.not_found", "Not found", 404),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        using var httpRequest = new HttpRequestMessage(HttpMethod.Put, $"/api/v1/vaults/{VaultName}/secrets/db-password")
        {
            Content = JsonContent.Create(new UpdateSecretRequest { Value = "v" }),
        };
        httpRequest.Headers.TryAddWithoutValidation("If-Match", "W/\"AQID\"");

        var response = await client.SendAsync(httpRequest);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task UpdateSecret_WhenConflict_ReturnsConflict()
    {
        var fakeService = new FakeSecretsService
        {
            UpdateResult = BusinessResult<UpdateSecretResponse>.Failure("concurrency.conflict", "ETag mismatch", 409),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        using var httpRequest = new HttpRequestMessage(HttpMethod.Put, $"/api/v1/vaults/{VaultName}/secrets/db-password")
        {
            Content = JsonContent.Create(new UpdateSecretRequest { Value = "v" }),
        };
        httpRequest.Headers.TryAddWithoutValidation("If-Match", "W/\"AQID\"");

        var response = await client.SendAsync(httpRequest);

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
    }

    [Fact]
    public async Task DeleteSecret_WhenNotFound_ReturnsNotFound()
    {
        var fakeService = new FakeSecretsService
        {
            DeleteResult = BusinessResult<bool>.Failure("secret.not_found", "Not found", 404),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        using var httpRequest = new HttpRequestMessage(HttpMethod.Delete, $"/api/v1/vaults/{VaultName}/secrets/db-password");
        httpRequest.Headers.TryAddWithoutValidation("If-Match", "W/\"AQID\"");

        var response = await client.SendAsync(httpRequest);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task DeleteSecret_WithoutIfMatch_ReturnsBadRequest()
    {
        using var factory = new SecretsApiFactory(new FakeSecretsService());
        using var client = factory.CreateClient();

        var response = await client.DeleteAsync($"/api/v1/vaults/{VaultName}/secrets/db-password");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task DeleteSecret_WhenConflict_ReturnsConflict()
    {
        var fakeService = new FakeSecretsService
        {
            DeleteResult = BusinessResult<bool>.Failure("concurrency.conflict", "ETag mismatch", 409),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        using var httpRequest = new HttpRequestMessage(HttpMethod.Delete, $"/api/v1/vaults/{VaultName}/secrets/db-password");
        httpRequest.Headers.TryAddWithoutValidation("If-Match", "W/\"AQID\"");

        var response = await client.SendAsync(httpRequest);

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
    }

    [Fact]
    public async Task RestoreSecret_WhenForbidden_ReturnsForbidden()
    {
        var fakeService = new FakeSecretsService
        {
            RestoreResult = BusinessResult<RestoreSecretResponse>.Failure("authorization.forbidden", "Forbidden", 403),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var response = await client.PostAsync($"/api/v1/vaults/{VaultName}/secrets/db-password/restore", content: null);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task RestoreSecret_WhenNotFound_ReturnsNotFound()
    {
        var fakeService = new FakeSecretsService
        {
            RestoreResult = BusinessResult<RestoreSecretResponse>.Failure("secret.not_found", "Not found", 404),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var response = await client.PostAsync($"/api/v1/vaults/{VaultName}/secrets/db-password/restore", content: null);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // SA-016 — Location header must not be duplicated
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task CreateSecret_ReturnsExactlyOneLocationHeader()
    {
        var fakeService = new FakeSecretsService
        {
            CreateResult = BusinessResult<CreateSecretResponse>.Success(
                new CreateSecretResponse("db-password", DateTime.UtcNow, DateTime.UtcNow, "W/\"AQID\"")),
        };

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var request = new CreateSecretRequest { Name = "db-password", Value = "plaintext" };
        var response = await client.PostAsJsonAsync($"/api/v1/vaults/{VaultName}/secrets", request);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        // Location must appear exactly once — SA-016 fix removes the duplicate manual assignment.
        Assert.Single(response.Headers.GetValues("Location"));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // SA-008 — Pagination ceiling
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task ListSecrets_WithLimitAboveCeiling_ClampedTo500()
    {
        var fakeService = new FakeSecretsService();

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var response = await client.GetAsync($"/api/v1/vaults/{VaultName}/secrets?limit=2147483647");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(500, fakeService.LastListRequest!.Limit);
    }

    [Fact]
    public async Task ListSecrets_WithLimitAtCeiling_IsAccepted()
    {
        var fakeService = new FakeSecretsService();

        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var response = await client.GetAsync($"/api/v1/vaults/{VaultName}/secrets?limit=500");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(500, fakeService.LastListRequest!.Limit);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // SA-004 — Secret name validation
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task CreateSecret_WithNameExceeding127Chars_ReturnsBadRequest()
    {
        using var factory = new SecretsApiFactory(new FakeSecretsService());
        using var client = factory.CreateClient();

        var request = new CreateSecretRequest { Name = new string('a', 128), Value = "value" };
        var response = await client.PostAsJsonAsync($"/api/v1/vaults/{VaultName}/secrets", request);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task CreateSecret_WithNameContainingInvalidChars_ReturnsBadRequest()
    {
        using var factory = new SecretsApiFactory(new FakeSecretsService());
        using var client = factory.CreateClient();

        var request = new CreateSecretRequest { Name = "my secret!", Value = "value" };
        var response = await client.PostAsJsonAsync($"/api/v1/vaults/{VaultName}/secrets", request);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task CreateSecret_WithValidName127Chars_IsAccepted()
    {
        var fakeService = new FakeSecretsService();
        using var factory = new SecretsApiFactory(fakeService);
        using var client = factory.CreateClient();

        var request = new CreateSecretRequest { Name = new string('a', 127), Value = "value" };
        var response = await client.PostAsJsonAsync($"/api/v1/vaults/{VaultName}/secrets", request);

        // Handler passes validation; fake service returns default success.
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // SA-005 — Secret value size limit
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task CreateSecret_WithValueExceeding128KB_ReturnsBadRequest()
    {
        using var factory = new SecretsApiFactory(new FakeSecretsService());
        using var client = factory.CreateClient();

        var request = new CreateSecretRequest { Name = "db-password", Value = new string('x', 128 * 1024 + 1) };
        var response = await client.PostAsJsonAsync($"/api/v1/vaults/{VaultName}/secrets", request);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task UpdateSecret_WithValueExceeding128KB_ReturnsBadRequest()
    {
        using var factory = new SecretsApiFactory(new FakeSecretsService());
        using var client = factory.CreateClient();

        using var httpRequest = new HttpRequestMessage(HttpMethod.Put, $"/api/v1/vaults/{VaultName}/secrets/db-password")
        {
            Content = JsonContent.Create(new UpdateSecretRequest { Value = new string('x', 128 * 1024 + 1) }),
        };
        httpRequest.Headers.TryAddWithoutValidation("If-Match", "W/\"AQID\"");

        var response = await client.SendAsync(httpRequest);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // SA-015 — ETag format validation
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task UpdateSecret_WithMalformedEtag_ReturnsBadRequest()
    {
        using var factory = new SecretsApiFactory(new FakeSecretsService());
        using var client = factory.CreateClient();

        using var httpRequest = new HttpRequestMessage(HttpMethod.Put, $"/api/v1/vaults/{VaultName}/secrets/db-password")
        {
            Content = JsonContent.Create(new UpdateSecretRequest { Value = "new-value" }),
        };
        httpRequest.Headers.TryAddWithoutValidation("If-Match", "AQID"); // bare value — not a weak ETag

        var response = await client.SendAsync(httpRequest);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task UpdateSecret_WithStrongEtag_ReturnsBadRequest()
    {
        using var factory = new SecretsApiFactory(new FakeSecretsService());
        using var client = factory.CreateClient();

        using var httpRequest = new HttpRequestMessage(HttpMethod.Put, $"/api/v1/vaults/{VaultName}/secrets/db-password")
        {
            Content = JsonContent.Create(new UpdateSecretRequest { Value = "new-value" }),
        };
        httpRequest.Headers.TryAddWithoutValidation("If-Match", "\"AQID\""); // strong ETag — should be rejected

        var response = await client.SendAsync(httpRequest);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task DeleteSecret_WithMalformedEtag_ReturnsBadRequest()
    {
        using var factory = new SecretsApiFactory(new FakeSecretsService());
        using var client = factory.CreateClient();

        using var httpRequest = new HttpRequestMessage(HttpMethod.Delete, $"/api/v1/vaults/{VaultName}/secrets/db-password");
        httpRequest.Headers.TryAddWithoutValidation("If-Match", "not-an-etag");

        var response = await client.SendAsync(httpRequest);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Windows identity propagation tests
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task ListSecrets_PropagatesWindowsIdentityToBusinessLayer()
    {
        // Arrange — supply a custom Windows user so we can assert the identity
        // arrives in the RequestContext that is handed to the business layer.
        var user = new WindowsUserContext(
            "CORP\\alice",
            "S-1-5-21-111-222-333-1001",
            ["S-1-5-21-111-222-333-512", "S-1-5-21-111-222-333-513"]);

        var fakeService = new FakeSecretsService();
        using var factory = new SecretsApiFactory(fakeService, user);
        using var client = factory.CreateClient();

        // Act
        await client.GetAsync($"/api/v1/vaults/{VaultName}/secrets");

        // Assert
        Assert.NotNull(fakeService.LastRequestContext);
        Assert.Equal("CORP\\alice", fakeService.LastRequestContext!.CallerIdentity);
        Assert.Equal("S-1-5-21-111-222-333-1001", fakeService.LastRequestContext.CallerSid);
        Assert.Contains("S-1-5-21-111-222-333-512", fakeService.LastRequestContext.CallerGroupSids);
        Assert.Contains("S-1-5-21-111-222-333-513", fakeService.LastRequestContext.CallerGroupSids);
    }

    [Fact]
    public async Task CreateSecret_PropagatesWindowsIdentityToBusinessLayer()
    {
        var user = new WindowsUserContext(
            "CORP\\bob",
            "S-1-5-21-111-222-333-1002",
            ["S-1-5-21-111-222-333-514"]);

        var fakeService = new FakeSecretsService();
        using var factory = new SecretsApiFactory(fakeService, user);
        using var client = factory.CreateClient();

        var request = new CreateSecretRequest { Name = "my-secret", Value = "value" };
        await client.PostAsJsonAsync($"/api/v1/vaults/{VaultName}/secrets", request);

        Assert.NotNull(fakeService.LastRequestContext);
        Assert.Equal("CORP\\bob", fakeService.LastRequestContext!.CallerIdentity);
        Assert.Equal("S-1-5-21-111-222-333-1002", fakeService.LastRequestContext.CallerSid);
        Assert.Contains("S-1-5-21-111-222-333-514", fakeService.LastRequestContext.CallerGroupSids);
    }

    // Creates a fresh SecretDisposableResponse backed by a real PinnedBuffer.
    // Used by tests that need to supply a success GetResult to FakeSecretsService.
    private static BusinessResult<SecretDisposableResponse> MakeGetResult(string name, string plaintext, string etag)
    {
        var bytes = Encoding.UTF8.GetBytes(plaintext);
        var buffer = new PinnedBuffer<byte>(bytes.Length);
        bytes.CopyTo(buffer.Span);
        return BusinessResult<SecretDisposableResponse>.Success(
            new SecretDisposableResponse(name, new SelfDestructSecret(buffer), DateTime.UtcNow, DateTime.UtcNow, etag));
    }

    private sealed class SecretsApiFactory : WebApplicationFactory<Vault.RestApi.Program>
    {
        // Default test identity used by all existing tests that do not supply a custom user.
        private static readonly WindowsUserContext DefaultUser = new(
            "TEST\\TestUser",
            "S-1-5-21-0-0-0-1001",
            []);

        private readonly FakeSecretsService _fakeSecretsService;
        private readonly WindowsUserContext _windowsUser;

        public SecretsApiFactory(FakeSecretsService fakeSecretsService, WindowsUserContext? windowsUser = null)
        {
            _fakeSecretsService = fakeSecretsService;
            _windowsUser = windowsUser ?? DefaultUser;
        }

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            const string connectionString = "Server=(localdb)\\MSSQLLocalDB;Database=master;Trusted_Connection=True;TrustServerCertificate=True;";
            Environment.SetEnvironmentVariable("ConnectionStrings__VaultDatabase", connectionString);

            builder.ConfigureTestServices(services =>
            {
                services.AddSingleton<ISecretsService>(_fakeSecretsService);

                // Swap Negotiate for the fake Windows auth handler so the test
                // HttpClient is treated as authenticated without a real NTLM/Kerberos
                // roundtrip. All existing tests get DefaultUser; new tests can pass
                // any identity they need.
                services.AddSingleton(_windowsUser);
                services.Configure<AuthenticationOptions>(opts =>
                {
                    opts.DefaultAuthenticateScheme = "Test";
                    opts.DefaultChallengeScheme = "Test";
                });
                services.AddAuthentication()
                    .AddScheme<AuthenticationSchemeOptions, WindowsTestAuthHandler>("Test", _ => { });
            });
        }
    }

    private sealed class FakeSecretsService : ISecretsService
    {
        public string? LastVaultName { get; private set; }

        public ListSecretsRequest? LastListRequest { get; private set; }

        public string? LastUpdateVaultName { get; private set; }

        public string? LastUpdateSecretName { get; private set; }

        public UpdateSecretCommand? LastUpdateCommand { get; private set; }

        public string? LastIfMatch { get; private set; }

        public string? LastDeleteVaultName { get; private set; }

        public string? LastDeleteSecretName { get; private set; }

        public string? LastDeleteIfMatch { get; private set; }

        public string? LastRestoreVaultName { get; private set; }

        public string? LastRestoreSecretName { get; private set; }

        public RequestContext? LastRequestContext { get; private set; }

        public BusinessResult<ListSecretsResponse> ListResult { get; set; }
            = BusinessResult<ListSecretsResponse>.Success(new ListSecretsResponse([], 50, 0, 0));

        public BusinessResult<SecretDisposableResponse> GetResult { get; set; }
            = MakeGetResult("db-password", "plaintext", "W/\"AQID\"");

        public BusinessResult<CreateSecretResponse> CreateResult { get; set; }
            = BusinessResult<CreateSecretResponse>.Success(new CreateSecretResponse("db-password", DateTime.UtcNow, DateTime.UtcNow, "W/\"AQID\""));

        public BusinessResult<UpdateSecretResponse> UpdateResult { get; set; }
            = BusinessResult<UpdateSecretResponse>.Success(new UpdateSecretResponse("db-password", DateTime.UtcNow, "W/\"AQID\""));

        public BusinessResult<bool> DeleteResult { get; set; }
            = BusinessResult<bool>.Success(true);

        public BusinessResult<RestoreSecretResponse> RestoreResult { get; set; }
            = BusinessResult<RestoreSecretResponse>.Success(new RestoreSecretResponse("db-password", DateTime.UtcNow));

        public Task<BusinessResult<ListSecretsResponse>> ListSecretsAsync(string vaultName, ListSecretsRequest request, RequestContext context, CancellationToken cancellationToken = default)
        {
            LastVaultName = vaultName;
            LastListRequest = request;
            LastRequestContext = context;
            return Task.FromResult(ListResult);
        }

        public Task<BusinessResult<SecretDisposableResponse>> GetSecretAsync(string vaultName, string name, RequestContext context, CancellationToken cancellationToken = default)
        {
            LastRequestContext = context;
            return Task.FromResult(GetResult);
        }

        // Creates a fresh SecretDisposableResponse backed by a real PinnedBuffer so the
        // integration-test HTTP pipeline can call ConsumeBytes exactly once during response write.
        private static BusinessResult<SecretDisposableResponse> MakeGetResult(string name, string plaintext, string etag)
        {
            var bytes = Encoding.UTF8.GetBytes(plaintext);
            var buffer = new PinnedBuffer<byte>(bytes.Length);
            bytes.CopyTo(buffer.Span);
            return BusinessResult<SecretDisposableResponse>.Success(
                new SecretDisposableResponse(name, new SelfDestructSecret(buffer), DateTime.UtcNow, DateTime.UtcNow, etag));
        }

        public Task<BusinessResult<CreateSecretResponse>> CreateSecretAsync(string vaultName, CreateSecretCommand command, RequestContext context, CancellationToken cancellationToken = default)
        {
            LastRequestContext = context;
            return Task.FromResult(CreateResult);
        }

        public Task<BusinessResult<UpdateSecretResponse>> UpdateSecretAsync(string vaultName, string name, UpdateSecretCommand command, string ifMatch, RequestContext context, CancellationToken cancellationToken = default)
        {
            LastUpdateVaultName = vaultName;
            LastUpdateSecretName = name;
            LastUpdateCommand = command;
            LastIfMatch = ifMatch;
            LastRequestContext = context;
            return Task.FromResult(UpdateResult);
        }

        public Task<BusinessResult<bool>> DeleteSecretAsync(string vaultName, string name, string ifMatch, RequestContext context, CancellationToken cancellationToken = default)
        {
            LastDeleteVaultName = vaultName;
            LastDeleteSecretName = name;
            LastDeleteIfMatch = ifMatch;
            LastRequestContext = context;
            return Task.FromResult(DeleteResult);
        }

        public Task<BusinessResult<RestoreSecretResponse>> RestoreSecretAsync(string vaultName, string name, RequestContext context, CancellationToken cancellationToken = default)
        {
            LastRestoreVaultName = vaultName;
            LastRestoreSecretName = name;
            LastRequestContext = context;
            return Task.FromResult(RestoreResult);
        }
    }
}
