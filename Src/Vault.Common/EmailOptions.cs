// <copyright file="EmailOptions.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Common;

/// <summary>
/// Configuration options for outbound SMTP e-mail.
/// Bind from the "Email" configuration section.
/// </summary>
public sealed class EmailOptions
{
    /// <summary>
    /// Gets or sets the SMTP server hostname or IP address.
    /// </summary>
    public string SmtpHost { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the SMTP server port (default 25).
    /// </summary>
    public int SmtpPort { get; set; } = 25;

    /// <summary>
    /// Gets or sets the From address used on outbound messages.
    /// </summary>
    public string FromAddress { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets a value indicating whether to use TLS when connecting to the SMTP server.
    /// Defaults to <see langword="true"/>.
    /// </summary>
    public bool EnableSsl { get; set; } = true;
}
