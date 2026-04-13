// <copyright file="CommandDispatcher.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.GuardClauses;

namespace Vault.Command.Services;

/// <summary>
/// Default implementation of CLI command dispatcher.
/// </summary>
public sealed class CommandDispatcher : ICommandDispatcher
{
    private readonly IReadOnlyDictionary<string, IVaultCommandHandler> _handlers;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<CommandDispatcher> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="CommandDispatcher"/> class.
    /// </summary>
    /// <param name="handlers">Registered command handlers.</param>
    /// <param name="loggerFactory">Logger factory.</param>
    public CommandDispatcher(IEnumerable<IVaultCommandHandler> handlers, ILoggerFactory? loggerFactory = null)
    {
        var handlerList = Guard.Against.Null(handlers).ToList();
        var duplicates = handlerList
            .GroupBy(h => h.ActionName, StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Count() > 1)
            .Select(g => g.Key)
            .ToList();

        if (duplicates.Count > 0)
        {
            throw new InvalidOperationException(
                $"Duplicate command handler ActionName(s) detected: {string.Join(", ", duplicates)}. Each action must be registered exactly once.");
        }

        _handlers = handlerList.ToDictionary(h => h.ActionName, StringComparer.OrdinalIgnoreCase);

        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<CommandDispatcher>();

        _logger.LogDebug("{CommandDispatcher} initialized.", nameof(CommandDispatcher));
    }

    /// <inheritdoc/>
    public async Task<int> DispatchAsync(IVaultDto dto, CancellationToken cancellationToken)
    {
        _logger.LogDebug("{Method}: dto: [object]", nameof(DispatchAsync));

        if (dto is null)
        {
            _logger.LogWarning("{Method}: DTO payload is required.", nameof(DispatchAsync));
            Console.Error.WriteLine("Command payload is required.");

            return (int)ExitCodes.ValidationError;
        }

        if (!_handlers.TryGetValue(dto.Action, out var handler))
        {
            _logger.LogWarning(
                "{Method}: No handler registered for action '{Action}'.",
                nameof(DispatchAsync),
                dto.Action);

            Console.Error.WriteLine($"No handler registered for action '{dto.Action}'.");

            return (int)ExitCodes.ValidationError;
        }

        return await handler.HandleAsync(dto, cancellationToken);
    }
}
