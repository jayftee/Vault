// <copyright file="IEmailNotifier.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Common;

/// <summary>
/// Sends operational alert e-mails. Implementations must not include
/// sensitive payload data — notification text only.
/// </summary>
public interface IEmailNotifier
{
    /// <summary>
    /// Sends an alert e-mail.
    /// </summary>
    /// <param name="recipients">One or more recipient e-mail addresses.</param>
    /// <param name="subject">The e-mail subject.</param>
    /// <param name="body">The plain-text body.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>A task representing the asynchronous send operation.</returns>
    Task SendAsync(IEnumerable<string> recipients, string subject, string body, CancellationToken cancellationToken = default);
}
