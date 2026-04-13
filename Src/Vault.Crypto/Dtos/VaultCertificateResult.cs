// <copyright file="VaultCertificateResult.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Cryptography.X509Certificates;

using Vault.Crypto.Models;

namespace Vault.Crypto.Dtos;

/// <summary>
/// Result of creating a Vault certificate.
/// </summary>
public sealed class VaultCertificateResult : IDisposable
{
    private readonly X509Certificate2 _certificate = null!;
    private readonly string _thumbprint = null!;
    private readonly string _vaultName = null!;
    private readonly int _keySizeInBits;
    private readonly Guid _certificateBindingId;
    private DateTimeOffset _notBefore;
    private DateTimeOffset _notAfter;

    /// <summary>
    /// Gets the created certificate with private key.
    /// </summary>
    public required X509Certificate2 Certificate
    {
        get => _certificate;
        init => _certificate = value ?? throw new ArgumentNullException(nameof(Certificate));
    }

    /// <summary>
    /// Gets the certificate thumbprint (SHA-1 hash).
    /// </summary>
    public required string Thumbprint
    {
        get => _thumbprint;
        init
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                throw new ArgumentException("Thumbprint must not be null or whitespace.", nameof(Thumbprint));
            }

            _thumbprint = value;
        }
    }

    /// <summary>
    /// Gets the vault name this certificate was created for.
    /// </summary>
    public required string VaultName
    {
        get => _vaultName;
        init
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                throw new ArgumentException("VaultName must not be null or whitespace.", nameof(VaultName));
            }

            _vaultName = value;
        }
    }

    /// <summary>
    /// Gets the RSA key size in bits.
    /// </summary>
    public required int KeySizeInBits
    {
        get => _keySizeInBits;
        init
        {
            if (!AllowedRsaKeySizeAttribute.AllowedSizes.Contains(value))
            {
                throw new ArgumentException("KeySizeInBits must be 2048, 3072, or 4096.", nameof(KeySizeInBits));
            }

            _keySizeInBits = value;
        }
    }

    /// <summary>
    /// Gets the certificate's NotBefore date.
    /// </summary>
    public required DateTimeOffset NotBefore
    {
        get => _notBefore;
        init
        {
            _notBefore = value;
            ValidateDateOrdering();
        }
    }

    /// <summary>
    /// Gets the certificate's NotAfter date.
    /// </summary>
    public required DateTimeOffset NotAfter
    {
        get => _notAfter;
        init
        {
            _notAfter = value;
            ValidateDateOrdering();
        }
    }

    /// <summary>
    /// Gets the certificate binding identifier embedded in the certificate.
    /// This value provides cryptographic binding between certificate and vault.
    /// </summary>
    public required Guid CertificateBindingId
    {
        get => _certificateBindingId;
        init
        {
            if (value == Guid.Empty)
            {
                throw new ArgumentException("CertificateBindingId must not be Guid.Empty.", nameof(CertificateBindingId));
            }

            _certificateBindingId = value;
        }
    }

    /// <summary>
    /// Disposes the certificate.
    /// </summary>
    public void Dispose()
    {
        Certificate?.Dispose();
        GC.SuppressFinalize(this);
    }

    /// <summary>
    /// Validates that NotBefore is strictly less than NotAfter when both have been set
    /// (i.e. both are non-default).
    /// </summary>
    private void ValidateDateOrdering()
    {
        if (_notBefore != default && _notAfter != default && _notBefore >= _notAfter)
        {
            throw new ArgumentException("NotBefore must be earlier than NotAfter.");
        }
    }
}
