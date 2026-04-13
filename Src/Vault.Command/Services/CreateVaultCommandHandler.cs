// <copyright file="CreateVaultCommandHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.GuardClauses;

namespace Vault.Command.Services;

/// <summary>
/// Handles the create action.
/// </summary>
public sealed class CreateVaultCommandHandler : IVaultCommandHandler
{
    private readonly ICreateVaultService _createVaultService;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<CreateVaultCommandHandler> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="CreateVaultCommandHandler"/> class.
    /// </summary>
    /// <param name="createVaultService">The create vault service.</param>
    /// <param name="loggerFactory">Logger factory.</param>
    public CreateVaultCommandHandler(ICreateVaultService createVaultService, ILoggerFactory? loggerFactory = null)
    {
        _createVaultService = Guard.Against.Null(createVaultService);

        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<CreateVaultCommandHandler>();

        _logger.LogDebug("{CreateVaultCommandHandler} initialized.", nameof(CreateVaultCommandHandler));
    }

    /// <inheritdoc/>
    public string ActionName => "create";

    /// <inheritdoc/>
    public Task<int> HandleAsync(IVaultDto dto, CancellationToken cancellationToken)
    {
        _logger.LogDebug("{Method}: dto: [object]", nameof(HandleAsync));

        if (dto is not CreateVaultDto createDto)
        {
            return Task.FromResult((int)ExitCodes.ValidationError);
        }

        return _createVaultService.RunAsync(createDto, cancellationToken);
    }
}
