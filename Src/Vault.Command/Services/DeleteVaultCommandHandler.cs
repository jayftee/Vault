// <copyright file="DeleteVaultCommandHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.GuardClauses;

namespace Vault.Command.Services;

/// <summary>
/// Handles the delete action.
/// </summary>
public sealed class DeleteVaultCommandHandler : IVaultCommandHandler
{
    private readonly IDeleteVaultService _deleteVaultService;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<DeleteVaultCommandHandler> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="DeleteVaultCommandHandler"/> class.
    /// </summary>
    /// <param name="deleteVaultService">Delete vault service.</param>
    /// <param name="loggerFactory">Logger factory.</param>
    public DeleteVaultCommandHandler(IDeleteVaultService deleteVaultService, ILoggerFactory? loggerFactory = null)
    {
        _deleteVaultService = Guard.Against.Null(deleteVaultService);
        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<DeleteVaultCommandHandler>();

        _logger.LogDebug("{DeleteVaultCommandHandler} initialized.", nameof(DeleteVaultCommandHandler));
    }

    /// <inheritdoc/>
    public string ActionName => "delete";

    /// <inheritdoc/>
    public Task<int> HandleAsync(IVaultDto dto, CancellationToken cancellationToken)
    {
        _logger.LogDebug("{Method}: dto: [object]", nameof(HandleAsync));

        if (dto is not DeleteVaultDto deleteDto)
        {
            return Task.FromResult((int)ExitCodes.ValidationError);
        }

        return _deleteVaultService.RunAsync(deleteDto, cancellationToken);
    }
}
