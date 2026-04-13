// <copyright file="ListVaultsCommandHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.GuardClauses;

namespace Vault.Command.Services;

/// <summary>
/// Handles the list action.
/// </summary>
public sealed class ListVaultsCommandHandler : IVaultCommandHandler
{
    private readonly IListVaultsService _listVaultsService;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<ListVaultsCommandHandler> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="ListVaultsCommandHandler"/> class.
    /// </summary>
    /// <param name="listVaultsService">List vaults service.</param>
    /// <param name="loggerFactory">Logger factory.</param>
    public ListVaultsCommandHandler(IListVaultsService listVaultsService, ILoggerFactory? loggerFactory = null)
    {
        _listVaultsService = Guard.Against.Null(listVaultsService);
        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<ListVaultsCommandHandler>();
    }

    /// <inheritdoc/>
    public string ActionName => "list";

    /// <inheritdoc/>
    public Task<int> HandleAsync(IVaultDto dto, CancellationToken cancellationToken)
    {
        _logger.LogDebug("{Method}: dto: [object]", nameof(HandleAsync));

        if (dto is not ListVaultsDto listDto)
        {
            return Task.FromResult((int)ExitCodes.ValidationError);
        }

        return _listVaultsService.RunAsync(listDto, cancellationToken);
    }
}
