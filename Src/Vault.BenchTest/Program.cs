// <copyright file="Program.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Vault.BenchTest;

/// <summary>
/// Stress-tests the Vault REST API GET-secret endpoint for a testbench vault.
/// </summary>
public static class Program
{
    /// <summary>
    /// Application entry point.
    /// </summary>
    /// <param name="args">
    /// Command-line arguments.
    /// Required: --VaultUrl, --VaultName.
    /// Optional: --Concurrency (default 10), --Duration (seconds, default 30).
    /// </param>
    /// <returns>Exit code (0 = success, 1 = error).</returns>
    public static async Task<int> Main(string[] args)
    {
        if (!TryParseArgs(args, out var vaultUrl, out var vaultName, out var concurrency, out var durationSeconds, out var parseError))
        {
            Console.Error.WriteLine(parseError);
            Console.Error.WriteLine();
            PrintUsage();
            return 1;
        }

        Console.WriteLine($"Vault.BenchTest — stress test for vault '{vaultName}'");
        Console.WriteLine($"  URL:         {vaultUrl}");
        Console.WriteLine($"  Concurrency: {concurrency}");
        Console.WriteLine($"  Duration:    {durationSeconds}s");
        Console.WriteLine();

        using var handler = new HttpClientHandler { UseDefaultCredentials = true };
        using var client = new HttpClient(handler) { BaseAddress = new Uri(vaultUrl) };

        Console.Write("Discovering secrets…");
        var secretNames = await DiscoverSecretsAsync(client, vaultName);
        if (secretNames.Count == 0)
        {
            Console.Error.WriteLine($"\nNo active secrets found in vault '{vaultName}'. Run 'Vault.Command.exe testbench' first.");
            return 1;
        }

        Console.WriteLine($" {secretNames.Count} found.");
        Console.WriteLine();
        Console.WriteLine($"Running GET stress test for {durationSeconds}s with {concurrency} workers…");
        Console.WriteLine();

        var latenciesMs = new ConcurrentBag<long>();
        var errorCount = 0;
        var cts = new CancellationTokenSource(TimeSpan.FromSeconds(durationSeconds));
        var sw = Stopwatch.StartNew();

        var workers = Enumerable.Range(0, concurrency).Select(workerId =>
            Task.Run(
                async () =>
                {
                    var rng = new Random((workerId * 31) + Environment.TickCount);

                    while (!cts.Token.IsCancellationRequested)
                    {
                        var name = secretNames[rng.Next(secretNames.Count)];
                        var url = $"/api/v1/vaults/{vaultName}/secrets/{Uri.EscapeDataString(name)}";

                        var requestSw = Stopwatch.StartNew();
                        try
                        {
                            using var response = await client.GetAsync(url, cts.Token);
                            requestSw.Stop();

                            if (response.IsSuccessStatusCode)
                            {
                                latenciesMs.Add(requestSw.ElapsedMilliseconds);
                            }
                            else
                            {
                                Interlocked.Increment(ref errorCount);
                            }
                        }
                        catch (OperationCanceledException)
                        {
                            // test duration expired — normal exit
                            break;
                        }
                        catch (Exception)
                        {
                            Interlocked.Increment(ref errorCount);
                        }
                    }
                },
                cts.Token)).ToArray();

        await Task.WhenAll(workers);
        sw.Stop();

        PrintReport(latenciesMs, errorCount, sw.Elapsed);

        return 0;
    }

    private static async Task<IReadOnlyList<string>> DiscoverSecretsAsync(HttpClient client, string vaultName)
    {
        try
        {
            var url = $"/api/v1/vaults/{Uri.EscapeDataString(vaultName)}/secrets?limit=500";
            using var response = await client.GetAsync(url);

            if (!response.IsSuccessStatusCode)
            {
                Console.Error.WriteLine($"\nList endpoint returned {(int)response.StatusCode}.");
                return [];
            }

            var json = await response.Content.ReadAsStringAsync();
            using var doc = JsonDocument.Parse(json);

            if (!doc.RootElement.TryGetProperty("items", out var items))
            {
                return [];
            }

            var names = new List<string>();
            foreach (var item in items.EnumerateArray())
            {
                if (item.TryGetProperty("isDeleted", out var deletedProp) && deletedProp.GetBoolean())
                {
                    continue;
                }

                if (item.TryGetProperty("name", out var nameProp))
                {
                    var name = nameProp.GetString();
                    if (!string.IsNullOrEmpty(name))
                    {
                        names.Add(name);
                    }
                }
            }

            return names;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"\nFailed to discover secrets: {ex.Message}");
            return [];
        }
    }

    private static void PrintReport(ConcurrentBag<long> latenciesMs, int errorCount, TimeSpan elapsed)
    {
        var sorted = latenciesMs.OrderBy(x => x).ToArray();
        var total = sorted.Length + errorCount;

        Console.WriteLine("═══════════════════════════════════════════════════");
        Console.WriteLine("  Benchmark Results");
        Console.WriteLine("═══════════════════════════════════════════════════");
        Console.WriteLine($"  Elapsed:       {elapsed.TotalSeconds:F1}s");
        Console.WriteLine($"  Total reqs:    {total:N0}");
        Console.WriteLine($"  Success:       {sorted.Length:N0}  ({(total > 0 ? 100.0 * sorted.Length / total : 0):F1}%)");
        Console.WriteLine($"  Errors:        {errorCount:N0}");
        Console.WriteLine($"  Req/s:         {(elapsed.TotalSeconds > 0 ? total / elapsed.TotalSeconds : 0):F1}");

        if (sorted.Length > 0)
        {
            Console.WriteLine($"  Latency min:   {sorted[0]} ms");
            Console.WriteLine($"  Latency p50:   {Percentile(sorted, 50)} ms");
            Console.WriteLine($"  Latency p95:   {Percentile(sorted, 95)} ms");
            Console.WriteLine($"  Latency p99:   {Percentile(sorted, 99)} ms");
            Console.WriteLine($"  Latency max:   {sorted[^1]} ms");
            Console.WriteLine($"  Latency avg:   {sorted.Average():F1} ms");
        }

        Console.WriteLine("═══════════════════════════════════════════════════");
    }

    private static long Percentile(long[] sorted, int pct)
    {
        if (sorted.Length == 0)
        {
            return 0;
        }

        var index = (int)Math.Ceiling(pct / 100.0 * sorted.Length) - 1;
        return sorted[Math.Max(0, Math.Min(index, sorted.Length - 1))];
    }

    private static bool TryParseArgs(
        string[] args,
        out string vaultUrl,
        out string vaultName,
        out int concurrency,
        out int durationSeconds,
        out string parseError)
    {
        vaultUrl = string.Empty;
        vaultName = string.Empty;
        concurrency = 10;
        durationSeconds = 30;
        parseError = string.Empty;

        var opts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        for (var i = 0; i < args.Length - 1; i += 2)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal))
            {
                parseError = $"Unexpected token '{args[i]}'. Expected named argument like --VaultUrl.";
                return false;
            }

            opts[args[i][2..]] = args[i + 1];
        }

        if (!opts.TryGetValue("VaultUrl", out vaultUrl!) || string.IsNullOrWhiteSpace(vaultUrl))
        {
            parseError = "--VaultUrl is required.";
            return false;
        }

        if (!opts.TryGetValue("VaultName", out vaultName!) || string.IsNullOrWhiteSpace(vaultName))
        {
            parseError = "--VaultName is required.";
            return false;
        }

        if (opts.TryGetValue("Concurrency", out var concurrencyStr))
        {
            if (!int.TryParse(concurrencyStr, out concurrency) || concurrency < 1)
            {
                parseError = "--Concurrency must be a positive integer.";
                return false;
            }
        }

        if (opts.TryGetValue("Duration", out var durationStr))
        {
            if (!int.TryParse(durationStr, out durationSeconds) || durationSeconds < 1)
            {
                parseError = "--Duration must be a positive integer (seconds).";
                return false;
            }
        }

        if (!Uri.TryCreate(vaultUrl, UriKind.Absolute, out _))
        {
            parseError = $"--VaultUrl '{vaultUrl}' is not a valid absolute URI.";
            return false;
        }

        return true;
    }

    private static void PrintUsage()
    {
        Console.WriteLine("Vault.BenchTest usage");
        Console.WriteLine();
        Console.WriteLine("  Vault.BenchTest.exe --VaultUrl <url> --VaultName <name> [options]");
        Console.WriteLine();
        Console.WriteLine("Required:");
        Console.WriteLine("  --VaultUrl     Base URL of the Vault REST API (e.g. https://localhost:5001)");
        Console.WriteLine("  --VaultName    Name of the vault to stress test");
        Console.WriteLine();
        Console.WriteLine("Optional:");
        Console.WriteLine("  --Concurrency  Number of concurrent workers (default: 10)");
        Console.WriteLine("  --Duration     Test duration in seconds (default: 30)");
        Console.WriteLine();
        Console.WriteLine("Example:");
        Console.WriteLine("  Vault.BenchTest.exe --VaultUrl https://localhost:5001 --VaultName bench-vault --Concurrency 20 --Duration 60");
    }
}
