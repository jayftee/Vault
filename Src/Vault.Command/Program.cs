// <copyright file="Program.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System;
using System.Security.Principal;

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Serilog;
using Serilog.Context;
using Serilog.Events;
using Serilog.Extensions.Logging;
using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.Command.Services;
using Vault.Common.Correlation;
using Vault.Core.Contracts;
using Vault.Core.Contracts.Cqrs;
using Vault.Core.Services;
using Vault.Core.Services.Cqrs;
using Vault.Crypto.Interfaces;
using Vault.Crypto.Services;
using Vault.Data.Extensions;

namespace Vault.Command;

/// <summary>
/// Console entry point for Vault data bootstrap operations.
/// </summary>
public static class Program
{
    /// <summary>
    /// Application entry point.
    /// </summary>
    /// <param name="args">Startup arguments.</param>
    /// <returns>Exit code.</returns>
    public static async Task<int> Main(string[] args)
    {
        var isLoggerInitialized = false;

        try
        {
            var bootstrapConfiguration = new ConfigurationBuilder()
                .AddJsonFile("appsettings.json", optional: true, reloadOnChange: false)
                .AddEnvironmentVariables()
                .Build();

            var configuredLevel = bootstrapConfiguration["Serilog:MinimumLevel:Default"] ?? "Information";

            if (!Enum.TryParse(configuredLevel, ignoreCase: true, out LogEventLevel minimumLevel))
            {
                minimumLevel = LogEventLevel.Information;
            }

            var loggerConfiguration = new LoggerConfiguration()
                .Enrich.FromLogContext()
                .MinimumLevel.Is(minimumLevel);

            var vaultOverride = bootstrapConfiguration["Serilog:MinimumLevel:Override:Vault"];
            if (Enum.TryParse(vaultOverride, ignoreCase: true, out LogEventLevel vaultLevel))
            {
                loggerConfiguration.MinimumLevel.Override("Vault", vaultLevel);
            }

            var microsoftOverride = bootstrapConfiguration["Serilog:MinimumLevel:Override:Microsoft"];
            if (Enum.TryParse(microsoftOverride, ignoreCase: true, out LogEventLevel microsoftLevel))
            {
                loggerConfiguration.MinimumLevel.Override("Microsoft", microsoftLevel);
            }

            var systemOverride = bootstrapConfiguration["Serilog:MinimumLevel:Override:System"];
            if (Enum.TryParse(systemOverride, ignoreCase: true, out LogEventLevel systemLevel))
            {
                loggerConfiguration.MinimumLevel.Override("System", systemLevel);
            }

            // -------------------------
            // Serilog configuration
            // -------------------------
            var logTemplate = "{Timestamp:yyyy-MM-dd HH:mm:ss.fff zzz} [{Level:u3}] [RID:{RequestId}] [User:{UserName}] {Message:lj}{NewLine}{Exception}";
            Log.Logger = loggerConfiguration
                .WriteTo.File(
                    path: "Logs/vault.command.log",
                    fileSizeLimitBytes: 10 * 1024 * 1024,
                    rollOnFileSizeLimit: true,
                    retainedFileCountLimit: 10,
                    outputTemplate: logTemplate)
                .CreateLogger();
            isLoggerInitialized = true;

            if (args.Length == 0 || IsHelpRequest(args))
            {
                PrintUsage();
                return (int)ExitCodes.Success;
            }

            var action = args[0].Trim().ToLowerInvariant();
            if (!IsSupportedAction(action))
            {
                Console.Error.WriteLine($"Unknown action '{args[0]}'.");
                Console.Error.WriteLine();
                PrintUsage();
                return (int)ExitCodes.ValidationError;
            }

            var builder = Host.CreateApplicationBuilder(args);

            // Expose an ILoggerFactory backed by Serilog so classes can create named loggers
            builder.Services.AddSingleton<ILoggerFactory>(sp =>
                LoggerFactory.Create(lb => lb.AddProvider(new SerilogLoggerProvider(Log.Logger, dispose: false))));

            builder.Services.AddLogging();
            builder.Services.AddVaultData(builder.Configuration);
            builder.Services.Configure<Vault.Crypto.Models.CryptoServiceOptions>(
                builder.Configuration.GetSection("Vault:Crypto"));

            builder.Services.AddSingleton<ICertificateManager>(sp =>
            {
                var options = sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<Vault.Crypto.Models.CryptoServiceOptions>>().Value;
                var loggerFactory = sp.GetService<ILoggerFactory>();
                return new CertificateManager(
                    options.VaultCertificateOid,
                    options.VaultCertificateFriendlyName,
                    loggerFactory);
            });
            builder.Services.AddSingleton<ICryptoService>(sp =>
            {
                var options = sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<Vault.Crypto.Models.CryptoServiceOptions>>().Value;
                var loggerFactory = sp.GetService<ILoggerFactory>();
                return new CryptoService(options, loggerFactory);
            });
            builder.Services.AddSingleton<ISecretCryptoService, SecretCryptoService>();
            builder.Services.AddSingleton<IActiveDirectoryService, ActiveDirectoryService>();
            builder.Services.AddSingleton<IOwnerGroupChecker, WindowsOwnerGroupChecker>();

            builder.Services.AddScoped<ITransactionCoordinator, SqlTransactionCoordinator>();
            builder.Services.AddScoped<IAuditSink, CliAuditSink>();

            builder.Services.AddSingleton<ICommandParser, CommandParser>();
            builder.Services.AddScoped<ICreateVaultService, CreateVaultService>();
            builder.Services.AddScoped<IListVaultsService, ListVaultsService>();
            builder.Services.AddScoped<IValidityService, ValidityService>();
            builder.Services.AddScoped<IUpdateVaultService, UpdateVaultService>();
            builder.Services.AddScoped<IPurgeVaultService, PurgeVaultService>();
            builder.Services.AddScoped<IDeleteVaultService, DeleteVaultService>();
            builder.Services.AddScoped<IRotateVaultService, RotateVaultService>();
            builder.Services.AddScoped<ITestbenchVaultService, TestbenchVaultService>();
            builder.Services.AddScoped<IVaultCommandHandler, CreateVaultCommandHandler>();
            builder.Services.AddScoped<IVaultCommandHandler, ListVaultsCommandHandler>();
            builder.Services.AddScoped<IVaultCommandHandler, ValidityCommandHandler>();
            builder.Services.AddScoped<IVaultCommandHandler, UpdateVaultCommandHandler>();
            builder.Services.AddScoped<IVaultCommandHandler, PurgeVaultCommandHandler>();
            builder.Services.AddScoped<IVaultCommandHandler, DeleteVaultCommandHandler>();
            builder.Services.AddScoped<IVaultCommandHandler, RotateVaultCommandHandler>();
            builder.Services.AddScoped<IVaultCommandHandler, TestbenchVaultCommandHandler>();
            builder.Services.AddScoped<ICommandDispatcher, CommandDispatcher>();

            // Request correlation — scoped per CLI invocation; set once before dispatch.
            builder.Services.AddScoped<RequestCorrelation>();
            builder.Services.AddScoped<IRequestCorrelation>(sp => sp.GetRequiredService<RequestCorrelation>());

            using var host = builder.Build();
            await using var scope = host.Services.CreateAsyncScope();

            // Populate correlation and push to Serilog so all downstream logs carry RequestId + UserName.
            var correlation = scope.ServiceProvider.GetRequiredService<RequestCorrelation>();
            correlation.RequestId = Guid.NewGuid().ToString();
            correlation.UserName = WindowsIdentity.GetCurrent().Name;
            using var logCtxRequestId = LogContext.PushProperty("RequestId", correlation.RequestId);
            using var logCtxUserName = LogContext.PushProperty("UserName", correlation.UserName);

            var parser = scope.ServiceProvider.GetRequiredService<ICommandParser>();

            if (!parser.TryParse(action, args.Skip(1).ToArray(), out var dto, out var parseError) || dto is null)
            {
                Console.Error.WriteLine(parseError ?? "Invalid command arguments.");
                Console.Error.WriteLine();

                PrintUsage();

                return (int)ExitCodes.ValidationError;
            }

            var dispatcher = scope.ServiceProvider.GetRequiredService<ICommandDispatcher>();

            using var cts = new CancellationTokenSource();

            Console.CancelKeyPress += (_, e) =>
            {
                e.Cancel = true; // Prevent the process from terminating immediately.
                Log.Information("Cancellation requested via Ctrl+C.");

                try
                {
                    cts.Cancel();
                }
                catch (ObjectDisposedException)
                {
                    // CTS already disposed — process is shutting down; safe to ignore.
                }
            };

            AppDomain.CurrentDomain.ProcessExit += (_, _) =>
            {
                try
                {
                    cts.Cancel();
                }
                catch (ObjectDisposedException)
                {
                    // CTS already disposed — process is shutting down; safe to ignore.
                }
            };

            try
            {
                return await dispatcher.DispatchAsync(dto, cts.Token);
            }
            catch (OperationCanceledException)
            {
                Log.Warning("Operation was cancelled.");
                return (int)ExitCodes.Cancelled;
            }
        }
        catch (Exception exception)
        {
            if (isLoggerInitialized)
            {
                Log.Fatal(exception, "Unhandled exception in Vault.Command.");

                Console.Error.WriteLine("Unexpected error. See logs for details.");
            }
            else
            {
                Console.Error.WriteLine("Fatal error initializing logger. Exception details:");
                Console.Error.WriteLine(exception.ToString());
            }

            return (int)ExitCodes.UnexpectedError;
        }
        finally
        {
            if (isLoggerInitialized)
            {
                Log.CloseAndFlush();
            }
        }
    }

    private static bool IsHelpRequest(string[] args)
    {
        return args.Length > 0 &&
            (string.Equals(args[0], "--help", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(args[0], "-h", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(args[0], "help", StringComparison.OrdinalIgnoreCase));
    }

    private static bool IsSupportedAction(string action)
    {
        return action is "create" or "update" or "list" or "validity" or "purge" or "delete" or "rotate" or "testbench";
    }

    private static void PrintUsage()
    {
        Console.WriteLine("Vault.Command usage");
        Console.WriteLine();
        Console.WriteLine("  Vault.Command.exe [action] [options]");
        Console.WriteLine();
        Console.WriteLine("Actions:");
        Console.WriteLine("  create     Create a new vault and active vault key.");
        Console.WriteLine("  update     Update vault description or contributor SID (vault name cannot be changed).");
        Console.WriteLine("  list       List vaults.");
        Console.WriteLine("  validity   List Vault certificate expiry dates (soonest expiry first).");
        Console.WriteLine("  purge      Purge soft-deleted secrets and inactive keys for a vault.");
        Console.WriteLine("  delete     Delete secrets, keys, and vault for a vault name.");
        Console.WriteLine("  rotate     Rotate the vault encryption certificate and re-encrypt all active secrets.");
        Console.WriteLine("  testbench  Create a vault with a real certificate and seed 100 benchmark secrets.");
        Console.WriteLine();
        Console.WriteLine("Named options are: (action-dependent):");
        Console.WriteLine("  create: --VaultName --VaultUsage --OwnerSID --ContributorSID [--ExportPath <path>]  (export password entered interactively, never as CLI arg)");
        Console.WriteLine("  update: --VaultName (required) [--VaultUsage] [--ContributorSID] (at least one required)");
        Console.WriteLine("  list:   no options");
        Console.WriteLine("  validity: no options");
        Console.WriteLine("  purge:     <VaultName>  (positional — no -- prefix)");
        Console.WriteLine("  delete:    <VaultName>  (positional — no -- prefix)");
        Console.WriteLine("  rotate:    <VaultName> [--ExportPath <path>]  (export password entered interactively, never as CLI arg)");
        Console.WriteLine("  testbench: --VaultName --OwnerSID --ContributorSID --ReaderSID");
        Console.WriteLine();
        Console.WriteLine("Examples:");
        Console.WriteLine("  Vault.Command.exe create --VaultName \"MyVault\" --VaultUsage \"App secrets\" --OwnerSID \"S-1-5-...\" --ContributorSID \"S-1-5-...\" --ExportPath \"C:\\keys\\MyVault.pfx\"");
        Console.WriteLine("  Vault.Command.exe update --VaultName \"MyVault\" --VaultUsage \"Updated description\"");
        Console.WriteLine("  Vault.Command.exe update --VaultName \"MyVault\" --ContributorSID \"S-1-5-...\"");
        Console.WriteLine("  Vault.Command.exe list");
        Console.WriteLine("  Vault.Command.exe validity");
        Console.WriteLine("  Vault.Command.exe purge my-vault");
        Console.WriteLine("  Vault.Command.exe delete my-vault");
        Console.WriteLine("  Vault.Command.exe testbench --VaultName \"bench-vault\" --OwnerSID \"S-1-5-...\" --ContributorSID \"S-1-5-...\" --ReaderSID \"S-1-5-...\"");
    }
}
