// <copyright file="Program.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

using Vault.Client;
using Vault.Client.Interfaces;
using Vault.Common.Security;

namespace Vault.Client.DotNetExample;

/// <summary>
/// Interactive console demonstrating Vault.Client lazy secret resolution against Vault.RestApi.
/// </summary>
public static class Program
{
    private const string TemplateName = "bench-vault.json.tmpl";

    /// <summary>
    /// Application entry point.
    /// </summary>
    /// <returns>Exit code (0 = success, 1 = startup error).</returns>
    public static async Task<int> Main()
    {
        var configuration = BuildConfiguration();

        try
        {
            var services = new ServiceCollection();
            services.AddVaultClient(configuration);
            await using var provider = services.BuildServiceProvider();

            var templatePath = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "config", TemplateName));

            var keys = LoadTemplateKeys(templatePath);

            if (keys.Count == 0)
            {
                Console.Error.WriteLine($"No properties found in template: {templatePath}");
                return 1;
            }

            Console.WriteLine("Vault.Client.DotNetExample");
            Console.WriteLine($"  Template  : {templatePath}");
            Console.WriteLine($"  Properties: {keys.Count}");
            Console.WriteLine();

            using var cts = new CancellationTokenSource();
            Console.CancelKeyPress += (sender, cancelArgs) =>
            {
                cancelArgs.Cancel = true;
                cts.Cancel();
            };

            // The config manager will load the template and resolve secrets
            // as needed when properties are accessed.
            var manager = provider.GetRequiredService<IVaultConfigManager>();

            var config = manager.GetConfig(TemplateName);

            await RunLoopAsync(config, keys, cts.Token);

            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Fatal error: {ex.Message}");
            return 1;
        }
    }

    private static IConfiguration BuildConfiguration()
    {
        return new ConfigurationBuilder()
            .SetBasePath(AppContext.BaseDirectory)
            .AddJsonFile("appsettings.json", optional: false, reloadOnChange: false)
            .Build();
    }

    private static IReadOnlyList<string> LoadTemplateKeys(string templatePath)
    {
        if (!File.Exists(templatePath))
        {
            Console.Error.WriteLine($"Template file not found: {templatePath}");
            return [];
        }

        using var stream = File.OpenRead(templatePath);
        using var document = JsonDocument.Parse(stream);

        return document.RootElement
            .EnumerateObject()
            .Select(static p => p.Name)
            .Where(static k => !k.StartsWith('_')) // Skip _comment and other metadata keys
            .OrderBy(static k => k, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static async Task RunLoopAsync(
        IVaultConfig config,
        IReadOnlyList<string> keys,
        CancellationToken cancellationToken)
    {
        var keySet = new HashSet<string>(keys, StringComparer.OrdinalIgnoreCase);

        Console.WriteLine("Type 'list' to get a list of available properties, Type 'quit' to exit.\n");

        while (!cancellationToken.IsCancellationRequested)
        {
            Console.WriteLine("Which config property do you want to get the value for");
            Console.Write("? ");

            var input = Console.ReadLine();

            if (input is null || cancellationToken.IsCancellationRequested)
            {
                break;
            }

            input = input.Trim();

            if (string.IsNullOrEmpty(input))
            {
                continue;
            }

            if (input.Equals("quit", StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine("Goodbye.");
                break;
            }

            if (input.Equals("list", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var key in keys)
                {
                    Console.WriteLine(key);
                }

                Console.WriteLine();
                continue;
            }

            if (!keySet.Contains(input))
            {
                Console.WriteLine($"Property '{input}' does not exist.\n");

                continue;
            }

            try
            {
                var value = await config.GetValueAsync(input, cancellationToken);

                Console.WriteLine($"[{input}] = [{FormatValue(value)}]");
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Error resolving '{input}': {ex.Message}");
            }

            Console.WriteLine();
        }
    }

    private static string FormatValue(object? value)
    {
        // vault:// entries return SelfDestructSecret — consume bytes and decode as UTF-8.
        // The caller is responsible for type conversion inside ConsumeBytes; the buffer
        // is zeroed immediately after the callback returns.
        if (value is SelfDestructSecret secret)
        {
            string? decoded = null;
            secret.ConsumeBytes(bytes => decoded = System.Text.Encoding.UTF8.GetString(bytes));
            return decoded ?? "(null)";
        }

        // Static template values (string, long, bool, JSON objects) pass through as-is.
        return value switch
        {
            null => "(null)",
            JsonElement element => element.GetRawText(),
            object => value.ToString() ?? "(null)",
        };
    }
}
