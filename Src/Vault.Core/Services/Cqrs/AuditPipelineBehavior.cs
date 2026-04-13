
using Microsoft.Extensions.Options;
using Vault.Common;
using Vault.Core.Contracts;
using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models;
using Vault.Core.Models.Cqrs;

namespace Vault.Core.Services.Cqrs;

/// <summary>
/// Emits audit entries around auditable message handling.
/// Respects <see cref="AuditOptions.EnableMutationAudit"/> and
/// <see cref="AuditOptions.EnableReadAudit"/> flags, and increments
/// <see cref="AuditTelemetry"/> counters for every operation regardless of those flags.
/// </summary>
/// <typeparam name="TMessage">Message type.</typeparam>
/// <typeparam name="TResult">Result type.</typeparam>
public sealed class AuditPipelineBehavior<TMessage, TResult> : IPipelineBehavior<TMessage, TResult>
{
    private readonly IAuditSink _auditSink;
    private readonly IClock _clock;
    private readonly AuditOptions _options;
    private readonly AuditTelemetry _telemetry;

    /// <summary>
    /// Initializes a new instance of the <see cref="AuditPipelineBehavior{TMessage, TResult}"/> class.
    /// </summary>
    /// <param name="auditSink">Audit sink.</param>
    /// <param name="clock">Clock.</param>
    /// <param name="options">Audit options.</param>
    /// <param name="telemetry">Runtime telemetry.</param>
    public AuditPipelineBehavior(
        IAuditSink auditSink,
        IClock clock,
        IOptions<AuditOptions> options,
        AuditTelemetry telemetry)
    {
        _auditSink = auditSink;
        _clock = clock;
        _options = options.Value;
        _telemetry = telemetry;
    }

    /// <inheritdoc/>
    public async Task<TResult> HandleAsync(TMessage message, Func<Task<TResult>> next, CancellationToken cancellationToken = default)
    {
        if (message is not IAuditableMessage auditable)
        {
            return await next();
        }

        var isMutation = message is ICommandMessage;

        try
        {
            var result = await next();

            var success = true;
            string? details = null;
            int? statusCode = null;
            if (TryExtractBusinessFailure(result, out var extractedDetails, out var extractedStatusCode))
            {
                success = false;
                details = extractedDetails;
                statusCode = extractedStatusCode;
            }

            IncrementTelemetry(auditable.Operation);

            if (ShouldAudit(isMutation))
            {
                await _auditSink.WriteAsync(CreateEntry(auditable, success, statusCode, details), cancellationToken);
            }

            return result;
        }
        catch (Exception exception)
        {
            IncrementTelemetry(auditable.Operation);

            if (ShouldAudit(isMutation))
            {
                await _auditSink.WriteAsync(CreateEntry(auditable, success: false, statusCode: 500, details: exception.Message), cancellationToken);
            }

            throw;
        }
    }

    private bool ShouldAudit(bool isMutation) =>
        isMutation ? _options.EnableMutationAudit : _options.EnableReadAudit;

    private void IncrementTelemetry(string operation)
    {
        switch (operation)
        {
            case AuditOperations.ReadSecret:   _telemetry.IncrementReads();    break;
            case AuditOperations.ListSecrets:  _telemetry.IncrementLists();    break;
            case AuditOperations.CreateSecret: _telemetry.IncrementCreates();  break;
            case AuditOperations.UpdateSecret: _telemetry.IncrementUpdates();  break;
            case AuditOperations.DeleteSecret: _telemetry.IncrementDeletes();  break;
            case AuditOperations.RestoreSecret: _telemetry.IncrementRestores(); break;
        }
    }

    private AuditEntry CreateEntry(IAuditableMessage message, bool success, int? statusCode, string? details)
    {
        var context = message.Context;

        return new AuditEntry(
            VaultName: message.VaultName,
            SecretName: message.SecretName,
            Operation: message.Operation,
            PerformedBy: context.CallerIdentity,
            PerformedBySid: context.CallerSid,
            CallerIp: context.RemoteIp,
            Success: success,
            StatusCode: statusCode,
            Details: details,
            ApiVersion: context.ApiVersion,
            CorrelationId: context.CorrelationId,
            PerformedAtUtc: _clock.UtcNow);
    }

    private static bool TryExtractBusinessFailure(TResult result, out string? details, out int? statusCode)
    {
        details = null;
        statusCode = null;

        if (result is null)
        {
            return false;
        }

        var resultType = result.GetType();
        var isSuccessProperty = resultType.GetProperty("IsSuccess");
        if (isSuccessProperty is null || isSuccessProperty.PropertyType != typeof(bool))
        {
            return false;
        }

        var isSuccess = (bool?)isSuccessProperty.GetValue(result);
        if (isSuccess is not false)
        {
            return false;
        }

        var errorProperty = resultType.GetProperty("Error");
        var errorDetailsProperty = resultType.GetProperty("Details");
        var statusCodeProperty = resultType.GetProperty("StatusCode");

        var error = errorProperty?.GetValue(result)?.ToString();
        var errorDetails = errorDetailsProperty?.GetValue(result)?.ToString();

        details = string.IsNullOrWhiteSpace(errorDetails) ? error : errorDetails;
        statusCode = statusCodeProperty?.GetValue(result) as int?;
        return true;
    }
}
