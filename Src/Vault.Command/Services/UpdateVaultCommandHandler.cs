// <copyright file="UpdateVaultCommandHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.GuardClauses;

namespace Vault.Command.Services;

/// <summary>
/// Handles the update action.
/// </summary>
public sealed class UpdateVaultCommandHandler : IVaultCommandHandler
{
    private readonly IUpdateVaultService _updateVaultService;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<UpdateVaultCommandHandler> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="UpdateVaultCommandHandler"/> class.
    /// </summary>
    /// <param name="updateVaultService">The update vault service.</param>
    /// <param name="loggerFactory">Logger factory.</param>
    public UpdateVaultCommandHandler(IUpdateVaultService updateVaultService, ILoggerFactory? loggerFactory = null)
    {
        _updateVaultService = Guard.Against.Null(updateVaultService);

        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<UpdateVaultCommandHandler>();

        _logger.LogDebug("{UpdateVaultCommandHandler} initialized.", nameof(UpdateVaultCommandHandler));
    }

    /// <inheritdoc/>
    public string ActionName => "update";

    /// <inheritdoc/>
    public Task<int> HandleAsync(IVaultDto dto, CancellationToken cancellationToken)
    {
        _logger.LogDebug("{Method}: dto: [object]", nameof(HandleAsync));

        if (dto is not UpdateVaultDto updateDto)
        {
            return Task.FromResult((int)ExitCodes.ValidationError);
        }

        return _updateVaultService.RunAsync(updateDto, cancellationToken);
    }
}
