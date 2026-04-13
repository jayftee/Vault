// <copyright file="SecretsApplicationService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Text.RegularExpressions;

using Vault.Core.Contracts;
using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models;
using Vault.Core.Models.Cqrs;

namespace Vault.Core.Services;

/// <summary>
/// Application-service facade that validates the vault-name format and dispatches the
/// appropriate CQRS command or query.  Vault existence and caller authorization are
/// resolved inside the individual handlers via a single consolidated JOIN so that no
/// vault-lookup round-trip is needed here.
/// </summary>
public sealed class SecretsApplicationService(ICommandBus commandBus, IQueryBus queryBus) : ISecretsService
{
    // Same rules enforced by the RestApi route-group filters and SQL constraints (defense-in-depth).
    // Format: 3-24 chars, [a-zA-Z0-9-], starts with letter, ends with letter or digit, no --.
    private static readonly Regex VaultNameRegex =
        new(@"^[a-zA-Z][a-zA-Z0-9-]*[a-zA-Z0-9]$", RegexOptions.Compiled);

    /// <inheritdoc/>
    public async Task<BusinessResult<ListSecretsResponse>> ListSecretsAsync(string vaultName, ListSecretsRequest request, RequestContext context, CancellationToken cancellationToken = default)
    {
        if (!IsValidVaultName(vaultName, out var nameError))
        {
            return BusinessResult<ListSecretsResponse>.Failure("vault.invalid_name", nameError, 400);
        }

        var query = new ListSecretsQuery(vaultName, request.Limit, request.Offset, request.NameFilter, request.ShowDeleted, context);
        return await queryBus.DispatchAsync<ListSecretsQuery, BusinessResult<ListSecretsResponse>>(query, cancellationToken);
    }

    /// <inheritdoc/>
    public async Task<BusinessResult<SecretDisposableResponse>> GetSecretAsync(string vaultName, string name, RequestContext context, CancellationToken cancellationToken = default)
    {
        if (!IsValidVaultName(vaultName, out var nameError))
        {
            return BusinessResult<SecretDisposableResponse>.Failure("vault.invalid_name", nameError, 400);
        }

        if (!IsValidSecretName(name, out var secretNameError))
        {
            return BusinessResult<SecretDisposableResponse>.Failure("secret.invalid_name", secretNameError, 400);
        }

        var query = new ReadSecretQuery(vaultName, name, context);
        return await queryBus.DispatchAsync<ReadSecretQuery, BusinessResult<SecretDisposableResponse>>(query, cancellationToken);
    }

    /// <inheritdoc/>
    public async Task<BusinessResult<CreateSecretResponse>> CreateSecretAsync(string vaultName, Vault.Core.Models.CreateSecretCommand command, RequestContext context, CancellationToken cancellationToken = default)
    {
        if (!IsValidVaultName(vaultName, out var nameError))
        {
            return BusinessResult<CreateSecretResponse>.Failure("vault.invalid_name", nameError, 400);
        }

        if (!IsValidSecretName(command.Name, out var secretNameError))
        {
            return BusinessResult<CreateSecretResponse>.Failure("secret.invalid_name", secretNameError, 400);
        }

        if (command.Value.Length > SecretConstants.MaxSecretValueLength)
        {
            return BusinessResult<CreateSecretResponse>.Failure("secret.value_too_large", $"Secret value must not exceed {SecretConstants.MaxSecretValueLength:N0} characters.", 400);
        }

        var createCommand = new Vault.Core.Models.Cqrs.CreateSecretCommand(vaultName, command.Name, command.Value, command.ReaderGroup, context);
        return await commandBus.DispatchAsync<Vault.Core.Models.Cqrs.CreateSecretCommand, BusinessResult<CreateSecretResponse>>(createCommand, cancellationToken);
    }

    /// <inheritdoc/>
    public async Task<BusinessResult<UpdateSecretResponse>> UpdateSecretAsync(string vaultName, string name, Vault.Core.Models.UpdateSecretCommand command, string ifMatch, RequestContext context, CancellationToken cancellationToken = default)
    {
        if (!IsValidVaultName(vaultName, out var nameError))
        {
            return BusinessResult<UpdateSecretResponse>.Failure("vault.invalid_name", nameError, 400);
        }

        if (!IsValidSecretName(name, out var secretNameError))
        {
            return BusinessResult<UpdateSecretResponse>.Failure("secret.invalid_name", secretNameError, 400);
        }

        if (command.Value is not null && command.Value.Length > SecretConstants.MaxSecretValueLength)
        {
            return BusinessResult<UpdateSecretResponse>.Failure("secret.value_too_large", $"Secret value must not exceed {SecretConstants.MaxSecretValueLength:N0} characters.", 400);
        }

        var updateCommand = new Vault.Core.Models.Cqrs.UpdateSecretCommand(vaultName, name, command.Value, command.ReaderGroup, ifMatch, context);
        return await commandBus.DispatchAsync<Vault.Core.Models.Cqrs.UpdateSecretCommand, BusinessResult<UpdateSecretResponse>>(updateCommand, cancellationToken);
    }

    /// <inheritdoc/>
    public async Task<BusinessResult<bool>> DeleteSecretAsync(string vaultName, string name, string ifMatch, RequestContext context, CancellationToken cancellationToken = default)
    {
        if (!IsValidVaultName(vaultName, out var nameError))
        {
            return BusinessResult<bool>.Failure("vault.invalid_name", nameError, 400);
        }

        if (!IsValidSecretName(name, out var secretNameError))
        {
            return BusinessResult<bool>.Failure("secret.invalid_name", secretNameError, 400);
        }

        var deleteCommand = new SoftDeleteSecretCommand(vaultName, name, ifMatch, context);
        return await commandBus.DispatchAsync<SoftDeleteSecretCommand, BusinessResult<bool>>(deleteCommand, cancellationToken);
    }

    /// <inheritdoc/>
    public async Task<BusinessResult<RestoreSecretResponse>> RestoreSecretAsync(string vaultName, string name, RequestContext context, CancellationToken cancellationToken = default)
    {
        if (!IsValidVaultName(vaultName, out var nameError))
        {
            return BusinessResult<RestoreSecretResponse>.Failure("vault.invalid_name", nameError, 400);
        }

        if (!IsValidSecretName(name, out var secretNameError))
        {
            return BusinessResult<RestoreSecretResponse>.Failure("secret.invalid_name", secretNameError, 400);
        }

        var restoreCommand = new RestoreSecretCommand(vaultName, name, context);
        return await commandBus.DispatchAsync<RestoreSecretCommand, BusinessResult<RestoreSecretResponse>>(restoreCommand, cancellationToken);
    }

    private static bool IsValidVaultName(string vaultName, out string error)
    {
        if (string.IsNullOrWhiteSpace(vaultName) || vaultName.Length < 3 || vaultName.Length > 24)
        {
            error = "Vault name must be between 3 and 24 characters.";
            return false;
        }

        if (vaultName.Contains("--", StringComparison.Ordinal))
        {
            error = "Vault name must not contain consecutive hyphens.";
            return false;
        }

        if (!VaultNameRegex.IsMatch(vaultName))
        {
            error = "Vault name must start with a letter, end with a letter or digit, and contain only letters, digits, and hyphens.";
            return false;
        }

        error = string.Empty;
        return true;
    }

    private static bool IsValidSecretName(string name, out string error)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 127)
        {
            error = "Secret name must be between 1 and 127 characters.";
            return false;
        }

        if (!SecretConstants.SecretNameRegex.IsMatch(name))
        {
            error = "Secret name must contain only letters, digits, and hyphens, and must start with a letter or digit.";
            return false;
        }

        error = string.Empty;
        return true;
    }
}

