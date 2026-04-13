using System.Data;

using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Vault.Data.Interfaces;

namespace Vault.RestApi.Test;

public class HealthEndpointsTests : IClassFixture<HealthApiFactory>
{
    private readonly HttpClient httpClient;

    public HealthEndpointsTests(HealthApiFactory factory)
    {
        const string connectionString = "Server=(localdb)\\MSSQLLocalDB;Database=master;Trusted_Connection=True;TrustServerCertificate=True;";
        Environment.SetEnvironmentVariable("ConnectionStrings__VaultDatabase", connectionString);
        httpClient = factory.CreateClient();
    }

    [Fact]
    public async Task LiveEndpoint_ReturnsOk()
    {
        var response = await httpClient.GetAsync("/api/v1/health/live");

        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task ReadyEndpoint_WhenConnectionStringConfigured_ReturnsOk()
    {
        var response = await httpClient.GetAsync("/api/v1/health/ready");

        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
    }
}

public sealed class HealthApiFactory : WebApplicationFactory<Vault.RestApi.Program>
{
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
    }
}

public class ReadyEndpointMissingConnectionStringTests
{
    [Fact]
    public async Task ReadyEndpoint_WhenDatabaseUnreachable_ReturnsServiceUnavailable()
    {
        using var factory = new WebApplicationFactory<Vault.RestApi.Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.ConfigureTestServices(services =>
                {
                    // Replace the real connection factory with one that always throws,
                    // simulating a database that is down or unreachable.
                    services.AddSingleton<ISqlConnectionFactory>(new ThrowingConnectionFactory());
                });
            });

        using var client = factory.CreateClient();

        var response = await client.GetAsync("/api/v1/health/ready");

        Assert.Equal(System.Net.HttpStatusCode.ServiceUnavailable, response.StatusCode);
    }

    private sealed class ThrowingConnectionFactory : ISqlConnectionFactory
    {
        public IDbConnection CreateConnection() =>
            throw new InvalidOperationException("Simulated database connection failure.");
    }
}
