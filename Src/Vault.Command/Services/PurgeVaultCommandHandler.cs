// <copyright file="PurgeVaultCommandHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.GuardClauses;

namespace Vault.Command.Services;

/// <summary>
/// Handles the purge action.
/// </summary>
public sealed class PurgeVaultCommandHandler : IVaultCommandHandler
{
    private readonly IPurgeVaultService _purgeVaultService;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<PurgeVaultCommandHandler> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="PurgeVaultCommandHandler"/> class.
    /// </summary>
    /// <param name="purgeVaultService">Purge vault service.</param>
    /// <param name="loggerFactory">Logger factory.</param>
    public PurgeVaultCommandHandler(IPurgeVaultService purgeVaultService, ILoggerFactory? loggerFactory = null)
    {
        _purgeVaultService = Guard.Against.Null(purgeVaultService);
        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<PurgeVaultCommandHandler>();

        _logger.LogDebug("{PurgeVaultCommandHandler} initialized.", nameof(PurgeVaultCommandHandler));
    }

    /// <inheritdoc/>
    public string ActionName => "purge";

    /// <inheritdoc/>
    public Task<int> HandleAsync(IVaultDto dto, CancellationToken cancellationToken)
    {
        _logger.LogDebug("{Method}: dto: [object]", nameof(HandleAsync));

        if (dto is not PurgeVaultDto purgeDto)
        {
            return Task.FromResult((int)ExitCodes.ValidationError);
        }

        return _purgeVaultService.RunAsync(purgeDto, cancellationToken);
    }
}
