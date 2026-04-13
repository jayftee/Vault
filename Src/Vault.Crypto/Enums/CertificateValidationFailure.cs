// <copyright file="CertificateValidationFailure.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Crypto.Enums;

/// <summary>
/// Enumerates the reasons a certificate can fail Vault validation.
/// Consumers use this to decide their own exception type and policy (e.g.
/// <see cref="Exceptions.VaultCryptoException"/> in <see cref="Services.CryptoService"/>,
/// <see cref="System.Security.Cryptography.CryptographicException"/> in
/// <see cref="Services.CertificateManager"/>).
/// </summary>
internal enum CertificateValidationFailure
{
    /// <summary>
    /// The certificate's validity period has not started or has expired.
    /// </summary>
    NotWithinValidityPeriod,

    /// <summary>
    /// The certificate subject does not start with "CN=Vault:" (case-insensitive).
    /// </summary>
    SubjectPatternMismatch,

    /// <summary>
    /// The certificate does not contain an RSA public key.
    /// </summary>
    MissingRsaPublicKey,

    /// <summary>
    /// The RSA key size is below the minimum requirement (2048 bits).
    /// </summary>
    KeySizeBelowMinimum,

    /// <summary>
    /// The Key Usage extension is present but does not permit
    /// <see cref="System.Security.Cryptography.X509Certificates.X509KeyUsageFlags.KeyEncipherment"/>
    /// or <see cref="System.Security.Cryptography.X509Certificates.X509KeyUsageFlags.DataEncipherment"/>.
    /// </summary>
    KeyUsageNotPermitted,

    /// <summary>
    /// The certificate's Enhanced Key Usage extension does not contain the expected Vault OID.
    /// </summary>
    MissingVaultOid,

    /// <summary>
    /// The certificate does not have an associated private key.
    /// </summary>
    MissingPrivateKey,
}
