// <copyright file="CommandParser.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Vault.Command.Models;
using Vault.Core.Contracts;
using Vault.GuardClauses;

namespace Vault.Command.Services;

/// <summary>
/// Named-argument parser for vault CLI commands.
/// </summary>
public sealed class CommandParser : ICommandParser
{
    private readonly IActiveDirectoryService _activeDirectoryService;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<CommandParser> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="CommandParser"/> class.
    /// </summary>
    /// <param name="activeDirectoryService">Active Directory service.</param>
    /// <param name="loggerFactory">Logger factory.</param>
    public CommandParser(IActiveDirectoryService activeDirectoryService, ILoggerFactory? loggerFactory = null)
    {
        _activeDirectoryService = Guard.Against.Null(activeDirectoryService);

        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<CommandParser>();

        _logger.LogDebug("{CommandParser} initialized.", nameof(CommandParser));
    }

    /// <inheritdoc/>
    public bool TryParse(string action, IReadOnlyList<string> arguments, out IVaultDto? dto, out string? error)
    {
        _logger.LogDebug("{Method}: action: {Action}, arguments: [object]", nameof(TryParse), action);

        dto = null;
        error = null;

        if (string.IsNullOrWhiteSpace(action))
        {
            error = "Action is required.";

            return false;
        }

        if (arguments is null)
        {
            error = "Arguments are required.";

            return false;
        }

        return action switch
        {
            "create" => TryParseCreate(arguments, out dto, out error),
            "update" => TryParseUpdate(arguments, out dto, out error),
            "list" => TryParseList(arguments, out dto, out error),
            "validity" => TryParseValidity(arguments, out dto, out error),
            "purge" => TryParseSinglePositionalArg(arguments, "purge", out dto, out error),
            "delete" => TryParseSinglePositionalArg(arguments, "delete", out dto, out error),
            "rotate" => TryParseRotate(arguments, out dto, out error),
            "testbench" => TryParseTestbench(arguments, out dto, out error),
            _ => FailUnknownAction(action, out error),
        };
    }

    private bool FailUnknownAction(string action, out string? error)
    {
        _logger.LogDebug("{Method}: action: {Action}, arguments: [object]", nameof(FailUnknownAction), action);

        error = $"Unknown action '{action}'.";

        return false;
    }

    private bool TryParseSinglePositionalArg(IReadOnlyList<string> arguments, string action, out IVaultDto? dto, out string? error)
    {
        _logger.LogDebug("{Method}: action: {Action}, arguments: [object]", nameof(TryParseSinglePositionalArg), action);

        dto = null;
        error = null;

        if (arguments.Count != 1 || string.IsNullOrWhiteSpace(arguments[0]))
        {
            error = $"The '{action}' action requires exactly one argument: <VaultName>.";

            return false;
        }

        var vaultName = arguments[0].Trim();

        dto = action switch
        {
            "purge" => new PurgeVaultDto(vaultName),
            "delete" => new DeleteVaultDto(vaultName),
            _ => null,
        };

        if (dto is null)
        {
            error = $"Unknown action '{action}'.";

            return false;
        }

        return true;
    }

    private bool TryParseUpdate(IReadOnlyList<string> arguments, out IVaultDto? dto, out string? error)
    {
        _logger.LogDebug("{Method}: arguments: [object]", nameof(TryParseUpdate));

        dto = null;
        error = null;

        if (!TryParseNamedArguments(arguments, out var options, out error))
        {
            return false;
        }

        if (!TryGetRequired(options, "VaultName", out var vaultName, out error))
        {
            return false;
        }

        options.TryGetValue("VaultUsage", out var vaultUsage);
        options.TryGetValue("ContributorSID", out var contributorSid);

        if (string.IsNullOrWhiteSpace(vaultUsage) && string.IsNullOrWhiteSpace(contributorSid))
        {
            error = "At least --VaultUsage or --ContributorSID must be provided.";

            return false;
        }

        string? normalizedContributorSid = null;

        if (!string.IsNullOrWhiteSpace(contributorSid))
        {
            if (!_activeDirectoryService.TryNormalizeSid(contributorSid, out var normalized, out var sidError))
            {
                error = $"--ContributorSID is invalid. {sidError}";

                return false;
            }

            normalizedContributorSid = normalized;
        }

        dto = new UpdateVaultDto(
            vaultName,
            string.IsNullOrWhiteSpace(vaultUsage) ? null : vaultUsage,
            normalizedContributorSid);

        return true;
    }

    private bool TryParseCreate(IReadOnlyList<string> arguments, out IVaultDto? dto, out string? error)
    {
        _logger.LogDebug("{Method}: arguments: [object], dto: [object]", nameof(TryParseCreate));

        dto = null;
        error = null;

        if (!TryParseNamedArguments(arguments, out var options, out error))
        {
            return false;
        }

        var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "VaultName",
            "VaultUsage",
            "OwnerSID",
            "ContributorSID",
            "ExportPath",
        };

        foreach (var key in options.Keys)
        {
            if (!allowed.Contains(key))
            {
                error = $"Unknown argument '--{key}' for 'create'.";

                return false;
            }
        }

        if (!TryGetRequired(options, "VaultName", out var vaultName, out error) ||
            !TryGetRequired(options, "VaultUsage", out var vaultUsage, out error) ||
            !TryGetRequired(options, "OwnerSID", out var ownerSid, out error) ||
            !TryGetRequired(options, "ContributorSID", out var contributorSid, out error))
        {
            return false;
        }

        if (!_activeDirectoryService.TryNormalizeSid(ownerSid, out var normalizedOwnerSid, out var ownerSidError))
        {
            error = $"--OwnerSID is invalid. {ownerSidError}";

            return false;
        }

        if (!_activeDirectoryService.TryNormalizeSid(contributorSid, out var normalizedContributorSid, out var contributorSidError))
        {
            error = $"--ContributorSID is invalid. {contributorSidError}";

            return false;
        }

        options.TryGetValue("ExportPath", out var exportPath);

        dto = new CreateVaultDto(
            vaultName,
            vaultUsage,
            normalizedOwnerSid,
            normalizedContributorSid,
            string.IsNullOrWhiteSpace(exportPath) ? null : exportPath);

        return true;
    }

    private bool TryParseTestbench(IReadOnlyList<string> arguments, out IVaultDto? dto, out string? error)
    {
        _logger.LogDebug("{Method}: arguments: [object]", nameof(TryParseTestbench));

        dto = null;
        error = null;

        if (!TryParseNamedArguments(arguments, out var options, out error))
        {
            return false;
        }

        if (!TryGetRequired(options, "VaultName", out var vaultName, out error) ||
            !TryGetRequired(options, "OwnerSID", out var ownerSid, out error) ||
            !TryGetRequired(options, "ContributorSID", out var contributorSid, out error) ||
            !TryGetRequired(options, "ReaderSID", out var readerSid, out error))
        {
            return false;
        }

        if (!_activeDirectoryService.TryNormalizeSid(ownerSid, out var normalizedOwnerSid, out var ownerSidError))
        {
            error = $"--OwnerSID is invalid. {ownerSidError}";

            return false;
        }

        if (!_activeDirectoryService.TryNormalizeSid(contributorSid, out var normalizedContributorSid, out var contributorSidError))
        {
            error = $"--ContributorSID is invalid. {contributorSidError}";

            return false;
        }

        if (!_activeDirectoryService.TryNormalizeSid(readerSid, out var normalizedReaderSid, out var readerSidError))
        {
            error = $"--ReaderSID is invalid. {readerSidError}";

            return false;
        }

        dto = new TestbenchVaultDto(vaultName, normalizedOwnerSid, normalizedContributorSid, normalizedReaderSid);

        return true;
    }

    private bool TryParseRotate(IReadOnlyList<string> arguments, out IVaultDto? dto, out string? error)
    {
        _logger.LogDebug("{Method}: arguments: [object]", nameof(TryParseRotate));

        dto = null;
        error = null;

        if (arguments.Count == 0 || string.IsNullOrWhiteSpace(arguments[0]))
        {
            error = "The 'rotate' action requires at least one argument: <VaultName>.";

            return false;
        }

        if (arguments.Count != 1 && arguments.Count != 3)
        {
            error = "The 'rotate' action accepts: <VaultName> [--ExportPath <path>].";

            return false;
        }

        var vaultName = arguments[0].Trim();
        string? exportPath = null;

        if (arguments.Count == 3)
        {
            if (!string.Equals(arguments[1], "--ExportPath", StringComparison.OrdinalIgnoreCase) ||
                string.IsNullOrWhiteSpace(arguments[2]))
            {
                error = "The 'rotate' action accepts one optional named argument: --ExportPath <path>.";

                return false;
            }

            exportPath = arguments[2].Trim();
        }

        dto = new RotateVaultDto(vaultName, exportPath);

        return true;
    }

    private bool TryParseList(IReadOnlyList<string> arguments, out IVaultDto? dto, out string? error)
    {
        dto = null;
        error = null;

        if (arguments.Count > 0)
        {
            error = "The 'list' action takes no arguments.";

            return false;
        }

        dto = new ListVaultsDto();

        return true;
    }

    private bool TryParseValidity(IReadOnlyList<string> arguments, out IVaultDto? dto, out string? error)
    {
        dto = null;
        error = null;

        if (arguments.Count > 0)
        {
            error = "The 'validity' action takes no arguments.";

            return false;
        }

        dto = new ValidityDto();

        return true;
    }

    private bool TryParseNamedArguments(
        IReadOnlyList<string> arguments,
        out Dictionary<string, string> options,
        out string? error)
    {
        options = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        error = null;

        _logger.LogDebug("{Method}: arguments: [object], options: [object]", nameof(TryParseNamedArguments));

        if (arguments.Count % 2 != 0)
        {
            error = "Named arguments must be provided as --Name value pairs.";

            return false;
        }

        for (var i = 0; i < arguments.Count; i += 2)
        {
            var key = arguments[i];
            var value = arguments[i + 1];

            if (!key.StartsWith("--", StringComparison.Ordinal))
            {
                error = $"Unexpected token '{key}'. Expected named argument like --VaultName.";

                return false;
            }

            if (string.IsNullOrWhiteSpace(value))
            {
                error = $"Argument '{key}' value is missing or empty.";

                return false;
            }

            var keyName = key[2..];

            if (options.ContainsKey(keyName))
            {
                error = $"Duplicate argument '--{keyName}' supplied. Each argument may only appear once.";

                return false;
            }

            options[keyName] = value.Trim();
        }

        return true;
    }

    private bool TryGetRequired(
        IReadOnlyDictionary<string, string> options,
        string key,
        out string value,
        out string? error)
    {
        _logger.LogDebug("{Method}: options: [object], key: {Key}", nameof(TryGetRequired), key);

        if (!options.TryGetValue(key, out value!) || string.IsNullOrWhiteSpace(value))
        {
            error = $"--{key} is required.";

            return false;
        }

        error = null;

        return true;
    }
}
