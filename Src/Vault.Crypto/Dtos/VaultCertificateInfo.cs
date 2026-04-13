// <copyright file="VaultCertificateInfo.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Crypto.Dtos;

/// <summary>
/// Information about a Vault certificate found in the certificate store.
/// </summary>
public sealed class VaultCertificateInfo
{
    private readonly string _thumbprint = null!;
    private readonly string _vaultName = null!;
    private readonly string _subject = null!;
    private readonly int _keySizeInBits;
    private DateTime _notBefore;
    private DateTime _notAfter;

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
    /// Gets the certificate subject.
    /// </summary>
    public required string Subject
    {
        get => _subject;
        init
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                throw new ArgumentException("Subject must not be null or whitespace.", nameof(Subject));
            }

            _subject = value;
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
            if (value < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(KeySizeInBits), "KeySizeInBits must not be negative.");
            }

            _keySizeInBits = value;
        }
    }

    /// <summary>
    /// Gets the certificate's NotBefore date (UTC).
    /// </summary>
    public required DateTime NotBefore
    {
        get => _notBefore;
        init
        {
            _notBefore = value;
            ValidateDateOrdering();
        }
    }

    /// <summary>
    /// Gets the certificate's NotAfter date (UTC).
    /// </summary>
    public required DateTime NotAfter
    {
        get => _notAfter;
        init
        {
            _notAfter = value;
            ValidateDateOrdering();
        }
    }

    /// <summary>
    /// Gets a value indicating whether the certificate has a private key.
    /// </summary>
    public required bool HasPrivateKey { get; init; }

    /// <summary>
    /// Gets a value indicating whether the certificate is currently valid (not expired).
    /// </summary>
    public required bool IsValid { get; init; }

    /// <summary>
    /// Gets a value indicating whether the certificate has the Vault custom OID.
    /// </summary>
    public required bool HasVaultOid { get; init; }

    /// <summary>
    /// Gets a value indicating whether the certificate's private key is exportable.
    /// Exportable keys are more vulnerable to theft. Non-exportable keys are recommended for production.
    /// </summary>
    public bool? IsExportable { get; init; }

    /// <summary>
    /// Gets the certificate binding identifier embedded in the certificate.
    /// Null if the certificate does not have the binding extension.
    /// </summary>
    public Guid? CertificateBindingId
    {
        get;
        init
        {
            if (value == Guid.Empty)
            {
                throw new ArgumentException("CertificateBindingId must not be Guid.Empty.", nameof(CertificateBindingId));
            }

            field = value;
        }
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
