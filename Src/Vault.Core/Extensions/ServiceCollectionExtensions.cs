using System.Threading.Channels;

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Vault.Core.Contracts;
using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models;
using Vault.Core.Models.Cqrs;
using Vault.Core.Services;
using Vault.Core.Services.Cqrs;
using Vault.Crypto.Interfaces;
using Vault.Crypto.Models;
using Vault.Crypto.Services;

namespace Vault.Core.Extensions;

/// <summary>
/// Registers Vault Core services.
/// </summary>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Adds business-layer contracts, dispatchers, and temporary service wiring.
    /// </summary>
    /// <param name="services">Service collection.</param>
    /// <returns>The same service collection.</returns>
    public static IServiceCollection AddVaultBusiness(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddSingleton<IActiveDirectoryService, ActiveDirectoryService>();
        services.AddSingleton<IIdentityContextService, IdentityContextService>();
        services.AddSingleton<IAuthorizationService, AuthorizationService>();
        services.AddSingleton<IClock, SystemClock>();
        services.AddSingleton<IConcurrencyService, ConcurrencyService>();
        services.AddSingleton<ICryptoService>(sp =>
        {
            var options = sp.GetRequiredService<IOptions<CryptoServiceOptions>>().Value;
            var loggerFactory = sp.GetService<ILoggerFactory>();
            return new CryptoService(options, loggerFactory);
        });
        services.AddSingleton<ISecretCryptoService, SecretCryptoService>();
        services.AddSingleton<IGroupSidLookup, WindowsGroupSidLookup>();
        services.AddSingleton<IReaderGroupResolver, ReaderGroupResolver>();

        // Audit options
        services.Configure<AuditOptions>(configuration.GetSection("AuditLog"));

        // Bounded channel — sized from config; created once as singleton shared by sink and drain service.
        services.AddSingleton<Channel<AuditEntry>>(sp =>
        {
            var opts = sp.GetRequiredService<IOptions<AuditOptions>>().Value;
            return Channel.CreateBounded<AuditEntry>(new BoundedChannelOptions(opts.QueueCapacity)
            {
                FullMode = BoundedChannelFullMode.DropWrite,
                SingleReader = true,
                SingleWriter = false,
            });
        });

        services.AddSingleton<LoggingAuditSink>();
        services.AddSingleton<AuditQueueSink>();
        services.AddSingleton<IAuditSink>(sp => new CompositeAuditSink(
            sp.GetRequiredService<LoggingAuditSink>(),
            sp.GetRequiredService<AuditQueueSink>()));
        services.AddScoped<ITransactionCoordinator, SqlTransactionCoordinator>();
        services.AddHostedService<AuditDrainService>();

        services.AddScoped<ICommandBus, CommandBus>();
        services.AddScoped<IQueryBus, QueryBus>();
        services.AddScoped<ICommandHandler<Vault.Core.Models.Cqrs.CreateSecretCommand, BusinessResult<CreateSecretResponse>>, CreateSecretCommandHandler>();
        services.AddScoped<ICommandHandler<Vault.Core.Models.Cqrs.UpdateSecretCommand, BusinessResult<UpdateSecretResponse>>, UpdateSecretCommandHandler>();
        services.AddScoped<ICommandHandler<Vault.Core.Models.Cqrs.SoftDeleteSecretCommand, BusinessResult<bool>>, SoftDeleteSecretCommandHandler>();
        services.AddScoped<ICommandHandler<Vault.Core.Models.Cqrs.RestoreSecretCommand, BusinessResult<RestoreSecretResponse>>, RestoreSecretCommandHandler>();
        services.AddScoped<IQueryHandler<ListSecretsQuery, BusinessResult<ListSecretsResponse>>, ListSecretsQueryHandler>();
        services.AddScoped<IQueryHandler<ReadSecretQuery, BusinessResult<SecretDisposableResponse>>, ReadSecretQueryHandler>();
        services.AddScoped(typeof(IPipelineBehavior<,>), typeof(CorrelationLoggingPipelineBehavior<,>));
        services.AddScoped(typeof(IPipelineBehavior<,>), typeof(ValidationPipelineBehavior<,>));
        services.AddScoped(typeof(IPipelineBehavior<,>), typeof(TransactionPipelineBehavior<,>));
        services.AddScoped(typeof(IPipelineBehavior<,>), typeof(AuditPipelineBehavior<,>));

        services.AddScoped<ISecretsService, SecretsApplicationService>();

        return services;
    }
}
