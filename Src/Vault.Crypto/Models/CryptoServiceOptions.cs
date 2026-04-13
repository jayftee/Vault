// <copyright file="CryptoServiceOptions.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Crypto.Models;

/// <summary>
/// Configuration options for <see cref="Services.CryptoService"/>.
/// </summary>
public class CryptoServiceOptions
{
    /// <summary>
    /// Default cache expiration duration in minutes.
    /// </summary>
    public const int DefaultCacheExpirationMinutes = 60;

    /// <summary>
    /// Gets or sets the OID that identifies Vault certificates in the Enhanced Key Usage extension.
    /// Must match the OID used by <see cref="Services.CertificateManager"/> when creating certificates.
    /// VCS-089: Required so that <see cref="Services.CryptoService"/> can validate that certificates
    /// used for encryption/decryption are genuine Vault certificates.
    /// </summary>
    [System.ComponentModel.DataAnnotations.Required(AllowEmptyStrings = false)]
    public required string VaultCertificateOid { get; set; }

    /// <summary>
    /// Gets or sets the friendly name assigned to the Vault certificate OID.
    /// Used by <see cref="Services.CertificateManager"/> when creating certificates.
    /// </summary>
    [System.ComponentModel.DataAnnotations.Required(AllowEmptyStrings = false)]
    public required string VaultCertificateFriendlyName { get; set; }

    /// <summary>
    /// Gets or sets the duration for which RSA key pairs are cached before expiration.
    /// Default: 60 minutes.
    /// Considerations:
    /// - Shorter duration: Better response to certificate rotation, higher CPU overhead
    /// - Longer duration: Better performance, slower response to certificate changes
    /// - For high-security scenarios: Consider 15-30 minutes
    /// - For performance-critical scenarios: Consider 2-4 hours.
    /// </summary>
    [CacheExpiration]
    public TimeSpan CacheExpiration { get; set; } = TimeSpan.FromMinutes(DefaultCacheExpirationMinutes);

    /// <summary>
    /// Gets or sets a value indicating whether to check certificate revocation status (CRL/OCSP).
    /// Default: true for production security.
    /// Can be disabled for testing scenarios or when certificates are self-signed without revocation infrastructure.
    /// </summary>
    public bool EnableRevocationCheck { get; set; } = true;

    /// <summary>
    /// Gets or sets the Windows identity to grant Read access to on newly created certificate
    /// private keys. This is typically the IIS application pool identity that needs to decrypt
    /// secrets (e.g. <c>"IIS AppPool\Vault"</c> or <c>"DOMAIN\serviceaccount"</c>).
    /// When null or empty, no private key ACL is set and the administrator must grant
    /// access manually.
    /// </summary>
    public string? PrivateKeyGrantIdentity { get; set; }
}
