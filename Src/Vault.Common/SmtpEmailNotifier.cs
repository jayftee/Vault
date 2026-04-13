// <copyright file="SmtpEmailNotifier.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using MailKit.Net.Smtp;
using MailKit.Security;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

using MimeKit;

namespace Vault.Common;

/// <summary>
/// Sends plain-text alert e-mails via unauthenticated SMTP using MailKit.
/// </summary>
public sealed class SmtpEmailNotifier : IEmailNotifier
{
    private readonly EmailOptions _options;
    private readonly ILogger<SmtpEmailNotifier> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="SmtpEmailNotifier"/> class.
    /// </summary>
    /// <param name="options">E-mail configuration.</param>
    /// <param name="logger">Logger.</param>
    public SmtpEmailNotifier(IOptions<EmailOptions> options, ILogger<SmtpEmailNotifier> logger)
    {
        _options = options.Value;
        _logger = logger;
    }

    /// <inheritdoc/>
    public async Task SendAsync(IEnumerable<string> recipients, string subject, string body, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(_options.SmtpHost))
        {
            _logger.LogWarning("Email alert skipped — SmtpHost is not configured.");
            return;
        }

        var recipientList = recipients.ToList();
        if (recipientList.Count == 0)
        {
            _logger.LogWarning("Email alert skipped — no recipients configured.");
            return;
        }

        try
        {
            var message = new MimeMessage();
            message.From.Add(MailboxAddress.Parse(_options.FromAddress));
            message.Subject = subject;
            message.Body = new TextPart("plain") { Text = body };

            foreach (var recipient in recipientList)
            {
                message.To.Add(MailboxAddress.Parse(recipient));
            }

            var socketOptions = _options.EnableSsl
                ? SecureSocketOptions.StartTlsWhenAvailable
                : SecureSocketOptions.None;

            using var client = new SmtpClient();
            await client.ConnectAsync(_options.SmtpHost, _options.SmtpPort, socketOptions, cancellationToken);
            await client.SendAsync(message, cancellationToken);
            await client.DisconnectAsync(quit: true, cancellationToken);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to send audit alert e-mail with subject '{Subject}'.", subject);
        }
    }
}
