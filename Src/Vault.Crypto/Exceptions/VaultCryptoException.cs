// <copyright file="VaultCryptoException.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Cryptography;

namespace Vault.Crypto.Exceptions;

/// <summary>
/// Exception thrown by Vault.Crypto operations to prevent information leakage.
/// All public error messages are generic; detailed information is logged internally with a correlation ID.
/// </summary>
public class VaultCryptoException : CryptographicException
{
    private const string GenericMessage = "Cryptographic operation failed. Contact support with the correlation ID for details.";

    /// <summary>
    /// Initializes a new instance of the <see cref="VaultCryptoException"/> class.
    /// </summary>
    /// <param name="correlationId">Unique identifier for correlating with internal logs.</param>
    public VaultCryptoException(string correlationId)
        : base(GenericMessage)
    {
        CorrelationId = correlationId;
        Data["CorrelationId"] = correlationId;
    }

    // VH-002 / IL-001: The internal constructor that accepted an inner exception has been
    // removed. Passing innerException to base() leaked error details (.InnerException.Message,
    // .GetType().Name, .StackTrace) to any external catcher, acting as an oracle for internal
    // state. The original exception is already logged at LogError(ex, ...) before throwing,
    // so no diagnostic information is lost.

    /// <summary>
    /// Gets the correlation ID for this exception.
    /// </summary>
    public string CorrelationId { get; }
}
