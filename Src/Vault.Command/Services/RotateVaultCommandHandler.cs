// <copyright file="RotateVaultCommandHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.GuardClauses;

namespace Vault.Command.Services;

/// <summary>
/// Handles the rotate action.
/// </summary>
public sealed class RotateVaultCommandHandler : IVaultCommandHandler
{
    private readonly IRotateVaultService _rotateVaultService;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<RotateVaultCommandHandler> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="RotateVaultCommandHandler"/> class.
    /// </summary>
    /// <param name="rotateVaultService">Rotate vault service.</param>
    /// <param name="loggerFactory">Logger factory.</param>
    public RotateVaultCommandHandler(IRotateVaultService rotateVaultService, ILoggerFactory? loggerFactory = null)
    {
        _rotateVaultService = Guard.Against.Null(rotateVaultService);
        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<RotateVaultCommandHandler>();

        _logger.LogDebug("{RotateVaultCommandHandler} initialized.", nameof(RotateVaultCommandHandler));
    }

    /// <inheritdoc/>
    public string ActionName => "rotate";

    /// <inheritdoc/>
    public Task<int> HandleAsync(IVaultDto dto, CancellationToken cancellationToken)
    {
        _logger.LogDebug("{Method}: dto: [object]", nameof(HandleAsync));

        if (dto is not RotateVaultDto rotateDto)
        {
            return Task.FromResult((int)ExitCodes.ValidationError);
        }

        return _rotateVaultService.RunAsync(rotateDto, cancellationToken);
    }
}
