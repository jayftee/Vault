// <copyright file="SecretsModels.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Core.Models;

public sealed record BusinessError(string Code, string Message, int StatusCode, string? Details = null);

public sealed record RequestContext(
    string CallerIdentity,
    string CallerSid,
    IReadOnlyList<string> CallerGroupSids,
    string CorrelationId,
    string? RemoteIp,
    string ApiVersion)
{
    public static RequestContext Empty { get; } = new(
        "unknown",
        string.Empty,
        Array.Empty<string>(),
        string.Empty,
        null,
        "v1");
}

/// <summary>
/// Represents the outcome of a business operation.
/// </summary>
/// <typeparam name="T">The value type.</typeparam>
public sealed class BusinessResult<T>
{
    /// <summary>
    /// Gets a value indicating whether the operation succeeded.
    /// </summary>
    public bool IsSuccess { get; }

    /// <summary>
    /// Gets the successful value.
    /// </summary>
    public T? Value { get; }

    /// <summary>
    /// Gets the error details when the operation fails.
    /// </summary>
    public BusinessError? ErrorInfo { get; }

    public string? Error => ErrorInfo?.Message;

    /// <summary>
    /// Gets optional error details.
    /// </summary>
    public string? Details => ErrorInfo?.Details;

    /// <summary>
    /// Gets the suggested status code.
    /// </summary>
    public int? StatusCode => ErrorInfo?.StatusCode;

    private BusinessResult(bool isSuccess, T? value, BusinessError? errorInfo)
    {
        if (isSuccess && errorInfo is not null)
        {
            throw new ArgumentException("Successful results cannot have an error.", nameof(errorInfo));
        }

        if (!isSuccess && errorInfo is null)
        {
            throw new ArgumentException("Failed results must include an error.", nameof(errorInfo));
        }

        IsSuccess = isSuccess;
        Value = value;
        ErrorInfo = errorInfo;
    }

    /// <summary>
    /// Creates a successful business result.
    /// </summary>
    /// <param name="value">The result value.</param>
    /// <returns>A successful result.</returns>
    public static BusinessResult<T> Success(T value) => new(true, value, null);

    public static BusinessResult<T> Failure(BusinessError error) => new(false, default, error);

    public static BusinessResult<T> Failure(string code, string message, int statusCode, string? details = null)
        => Failure(new BusinessError(code, message, statusCode, details));

    /// <summary>
    /// Creates a failed business result.
    /// </summary>
    /// <param name="error">The error message.</param>
    /// <param name="statusCode">The suggested status code.</param>
    /// <param name="details">Optional error details.</param>
    /// <returns>A failed result.</returns>
    public static BusinessResult<T> Failure(string error, int statusCode, string? details = null)
        => Failure("business.error", error, statusCode, details);
}

public sealed record ListSecretsRequest(int Limit = 50, int Offset = 0, string? NameFilter = null, bool ShowDeleted = false);

public sealed record SecretListItem(string Name, DateTime CreatedAt, DateTime LastUpdatedAt, bool IsDeleted);

public sealed record ListSecretsResponse(IReadOnlyList<SecretListItem> Items, int Limit, int Offset, int Total);

/// <summary>
/// Carries the decrypted secret from the business layer to the HTTP layer without
/// ever materialising the plaintext as a CLR <see langword="string"/>.
/// The caller is responsible for disposing this instance after use.  The inner
/// <see cref="Vault.Common.Security.SelfDestructSecret"/> finaliser provides
/// orphan-safety: if the caller forgets, the pinned buffer is still zeroed by GC.
/// </summary>
public sealed class SecretDisposableResponse : IDisposable
{
    private readonly Vault.Common.Security.SelfDestructSecret _plaintextValue;

    public SecretDisposableResponse(
        string name,
        Vault.Common.Security.SelfDestructSecret plaintextValue,
        DateTime createdAt,
        DateTime lastUpdatedAt,
        string eTag)
    {
        Name = name;
        _plaintextValue = plaintextValue;
        CreatedAt = createdAt;
        LastUpdatedAt = lastUpdatedAt;
        ETag = eTag;
    }

    public string Name { get; }

    /// <summary>
    /// Gets the self-destructing secret wrapper.  Call <c>ConsumeBytes</c> exactly
    /// once to write the bytes; the buffer is zeroed immediately on callback return.
    /// </summary>
    public Vault.Common.Security.SelfDestructSecret PlaintextValue => _plaintextValue;

    public DateTime CreatedAt { get; }

    public DateTime LastUpdatedAt { get; }

    public string ETag { get; }

    /// <inheritdoc/>
    public void Dispose() => _plaintextValue.Dispose();
}

public sealed record CreateSecretCommand(string Name, string Value, string? ReaderGroup);

public sealed record CreateSecretResponse(string Name, DateTime CreatedAt, DateTime LastUpdatedAt, string ETag);

public sealed record UpdateSecretCommand(string? Value, string? ReaderGroup);

public sealed record UpdateSecretResponse(string Name, DateTime LastUpdatedAt, string ETag);

public sealed record RestoreSecretResponse(string Name, DateTime LastUpdatedAt);