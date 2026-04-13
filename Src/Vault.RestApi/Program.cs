// <copyright file="Program.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.OpenApi;
using Microsoft.AspNetCore.Server.IISIntegration;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Scalar.AspNetCore;
using Serilog;
using Serilog.Context;
using Serilog.Extensions.Logging;
using Vault.Common;
using Vault.Common.Correlation;
using Vault.Core.Contracts;
using Vault.Core.Extensions;
using Vault.Data.Extensions;

namespace Vault.RestApi;

/// <summary>
/// Hosts the Vault REST API application.
/// </summary>
public class Program
{
    /// <summary>
    /// Configures and starts the web host.
    /// </summary>
    /// <param name="args">The startup arguments.</param>
    public static void Main(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);

        // -------------------------
        // Serilog configuration
        // -------------------------
        var logTemplate = "{Timestamp:yyyy-MM-dd HH:mm:ss.fff zzz} [{Level:u3}] [RID:{RequestId}] [User:{UserName}] {Message:lj}{NewLine}{Exception}";
        Log.Logger = new LoggerConfiguration()
            .Enrich.FromLogContext()
            .MinimumLevel.Information()
            .WriteTo.Console(outputTemplate: logTemplate)
            .WriteTo.File(
                path: "Logs/vault.log",
                fileSizeLimitBytes: 10 * 1024 * 1024,
                rollOnFileSizeLimit: true,
                retainedFileCountLimit: 10,
                outputTemplate: logTemplate)
            .CreateLogger();

        builder.Host.UseSerilog();

        // Register services
        // IISDefaults.AuthenticationScheme tells ASP.NET Core to honour the WindowsPrincipal
        // that the IIS in-process hosting module injects before UseAuthentication runs.
        // IIS must be configured with Windows Authentication only (anonymous disabled);
        // the NTLM/Kerberos handshake is handled entirely by IIS — no Negotiate package needed.
        // In tests, ConfigureTestServices replaces the default scheme with a fake handler
        // that synthesises a WindowsPrincipal from a configurable WindowsUserContext.
        builder.Services.AddAuthentication(IISDefaults.AuthenticationScheme);
        builder.Services.AddAuthorization();
        builder.Services.AddOpenApi();

        builder.Services.AddLogging();
        builder.Services.AddVaultData(builder.Configuration);

        builder.Services.Configure<Vault.Crypto.Models.CryptoServiceOptions>(
            builder.Configuration.GetSection("Vault:Crypto"));

        builder.Services.AddVaultCommon(builder.Configuration);
        builder.Services.AddVaultBusiness(builder.Configuration);

        // Request correlation — scoped per HTTP request; populated by the correlation middleware.
        builder.Services.AddScoped<RequestCorrelation>();
        builder.Services.AddScoped<IRequestCorrelation>(sp => sp.GetRequiredService<RequestCorrelation>());

        // Register handlers for DI
        builder.Services.AddTransient<Vault.RestApi.Handlers.ListSecretsHandler>();
        builder.Services.AddTransient<Vault.RestApi.Handlers.CreateSecretHandler>();
        builder.Services.AddTransient<Vault.RestApi.Handlers.GetSecretHandler>();
        builder.Services.AddTransient<Vault.RestApi.Handlers.UpdateSecretHandler>();
        builder.Services.AddTransient<Vault.RestApi.Handlers.DeleteSecretHandler>();
        builder.Services.AddTransient<Vault.RestApi.Handlers.RestoreSecretHandler>();
        builder.Services.AddTransient<Vault.RestApi.Handlers.HealthStatusHandler>();

        var app = builder.Build();

        // When hosted as an IIS application under a virtual path (e.g. /vault),
        // UsePathBase strips the prefix so ASP.NET Core routing sees the correct
        // relative paths. IIS sets the ASPNETCORE_APPL_PATH variable automatically;
        // locally (Kestrel) it is unset, so PathBase remains "/".
        var pathBase = builder.Configuration["ASPNETCORE_APPL_PATH"] ?? "/";
        if (!string.IsNullOrEmpty(pathBase) && pathBase != "/")
        {
            app.UsePathBase(pathBase);
        }

        // OpenAPI + Scalar API reference UI.
        // This is an internal API behind Windows Authentication, so the interactive
        // documentation is safe to expose in all environments.
        app.MapOpenApi();
        app.MapScalarApiReference();

        app.UseHttpsRedirection();

        // SA-014 — emit security headers on every response.
        // Cache-Control: no-store is scoped to API routes only; Scalar (dev UI) serves
        // static assets that browsers need to cache for acceptable load performance.
        app.Use(async (context, next) =>
        {
            context.Response.Headers["Strict-Transport-Security"] = "max-age=31536000";
            context.Response.Headers["X-Content-Type-Options"] = "nosniff";
            context.Response.Headers["X-Frame-Options"] = "DENY";

            if (context.Request.Path.StartsWithSegments("/api"))
            {
                context.Response.Headers["Cache-Control"] = "no-store";
            }

            await next();
        });

        app.UseAuthentication();

        // Correlation middleware — runs after authentication so context.User (Windows principal) is populated.
        // Extracts or generates RequestId, writes to the scoped RequestCorrelation, and pushes both
        // RequestId and UserName to Serilog LogContext for the entire request so every downstream
        // log entry — Business, Crypto, Data — carries them automatically.
        app.Use(async (context, next) =>
        {
            var requestId = context.Request.Headers["X-Correlation-ID"].FirstOrDefault()
                ?? Guid.NewGuid().ToString();
            var userName = context.User?.Identity?.Name ?? "anonymous";

            var correlation = context.RequestServices.GetRequiredService<RequestCorrelation>();
            correlation.RequestId = requestId;
            correlation.UserName = userName;

            context.Response.Headers["X-Correlation-ID"] = requestId;

            using (LogContext.PushProperty("RequestId", requestId))
            using (LogContext.PushProperty("UserName", userName))
            {
                await next(context);
            }
        });

        app.UseAuthorization();

        // Map route modules (per-file)
        app.MapSecretRoutes();
        app.MapHealthRoutes();

        app.Run();
    }
}
