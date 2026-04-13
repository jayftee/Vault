// <copyright file="ServiceCollectionExtensions.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Vault.Common;

/// <summary>
/// Extension methods for registering Vault.Common services.
/// </summary>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registers common cross-cutting services: telemetry singleton, e-mail notifier,
    /// and binds <see cref="EmailOptions"/> from the "Email" configuration section.
    /// </summary>
    /// <param name="services">Service collection.</param>
    /// <param name="configuration">Application configuration.</param>
    /// <returns>The same service collection.</returns>
    public static IServiceCollection AddVaultCommon(this IServiceCollection services, IConfiguration configuration)
    {
        services.Configure<EmailOptions>(configuration.GetSection("Email"));
        services.AddSingleton<AuditTelemetry>();
        services.AddSingleton<IEmailNotifier, SmtpEmailNotifier>();

        return services;
    }
}
