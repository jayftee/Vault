// <copyright file="ICertificateManager.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Cryptography.X509Certificates;

using Vault.Crypto.Dtos;

namespace Vault.Crypto.Interfaces;

/// <summary>
/// Manages Vault encryption certificates including creation, installation, and export.
/// </summary>
public interface ICertificateManager
{
    /// <summary>
    /// Creates a new self-signed certificate for a vault with proper security attributes.
    /// </summary>
    /// <param name="options">Configuration options for the certificate.</param>
    /// <returns>A <see cref="VaultCertificateResult"/> containing the created certificate and metadata.</returns>
    VaultCertificateResult CreateVaultCertificate(VaultCertificateOptions options);

    /// <summary>
    /// Installs a certificate to the LocalMachine certificate store.
    /// </summary>
    /// <param name="certificate">The certificate to install.</param>
    /// <param name="storeName">The store name (default is My/Personal).</param>
    /// <param name="validateAsVaultCertificate">Indicates whether to validate the certificate as a Vault certificate before installation.</param>
    void InstallCertificate(X509Certificate2 certificate, StoreName storeName = StoreName.My, bool validateAsVaultCertificate = false);

    /// <summary>
    /// Exports a certificate with its private key to a PFX file.
    /// </summary>
    /// <param name="thumbprint">The thumbprint of the certificate to export.</param>
    /// <param name="outputPath">The path where the PFX file will be saved.</param>
    /// <param name="password">The password to protect the PFX file.</param>
    void ExportCertificateToPfx(string thumbprint, string outputPath, string password);

    /// <summary>
    /// Imports a certificate from a PFX file to the LocalMachine certificate store.
    /// </summary>
    /// <param name="pfxPath">The path to the PFX file.</param>
    /// <param name="password">The password to decrypt the PFX file.</param>
    /// <param name="storeName">The store name (default is My/Personal).</param>
    /// <param name="markKeyAsExportable">
    /// When <see langword="true"/> the imported private key is marked exportable, allowing it to
    /// be re-exported from the store. Defaults to <see langword="false"/> so that imported keys
    /// are non-exportable, matching the principle of least privilege. Set to <see langword="true"/>
    /// only when the certificate must be transferred to another machine.
    /// </param>
    /// <returns>The thumbprint of the imported certificate.</returns>
    string ImportCertificateFromPfx(string pfxPath, string password, StoreName storeName = StoreName.My, bool markKeyAsExportable = false);

    /// <summary>
    /// Validates that a certificate meets all Vault security requirements.
    /// </summary>
    /// <param name="thumbprint">The thumbprint of the certificate to validate.</param>
    /// <exception cref="System.Security.Cryptography.CryptographicException">Thrown when validation fails with details of the failure.</exception>
    void ValidateVaultCertificate(string thumbprint);

    /// <summary>
    /// Removes a certificate from the LocalMachine certificate store.
    /// </summary>
    /// <param name="thumbprint">The thumbprint of the certificate to remove.</param>
    /// <param name="storeName">The store name (default is My/Personal).</param>
    void RemoveCertificate(string thumbprint, StoreName storeName = StoreName.My);

    /// <summary>
    /// Lists all Vault certificates in the LocalMachine certificate store.
    /// Only returns certificates that were created by the Vault system (CN=Vault: pattern).
    /// Note: May return multiple certificates with the same vault name during key rotation periods.
    /// </summary>
    /// <param name="storeName">The store name (default is My/Personal).</param>
    /// <param name="maxResults">Maximum number of certificates to return (default 1000, prevents DoS via certificate store pollution).</param>
    /// <returns>A list of <see cref="VaultCertificateInfo"/> for each Vault certificate found.</returns>
    List<VaultCertificateInfo> ListVaultCertificates(StoreName storeName = StoreName.My, int maxResults = 1000);

    /// <summary>
    /// Extracts the vault name from a certificate identified by its thumbprint.
    /// </summary>
    /// <param name="thumbprint">The certificate thumbprint.</param>
    /// <returns>The vault name extracted from the certificate subject, or null if certificate not found.</returns>
    string? GetVaultNameFromCertificate(string thumbprint);

    /// <summary>
    /// Checks if a certificate was created by the Vault system.
    /// Validates the subject pattern (CN=Vault:) and requires the presence of the Vault OID
    /// in the Enhanced Key Usage extension.
    /// </summary>
    /// <param name="thumbprint">The thumbprint of the certificate to check.</param>
    /// <returns>True if the certificate is a Vault certificate, false otherwise.</returns>
    bool IsVaultCertificate(string thumbprint);

    /// <summary>
    /// Grants a Windows identity Read access to the private key of the certificate
    /// identified by its thumbprint. This is required for service accounts (such as
    /// IIS application pool identities) that need to decrypt secrets but do not run
    /// under an account that has default access to the private key.
    /// </summary>
    /// <param name="thumbprint">The thumbprint of the certificate whose private key ACL should be modified.</param>
    /// <param name="identityReference">The Windows identity (e.g. <c>"IIS AppPool\\Vault"</c> or <c>"DOMAIN\\account"</c>) to grant Read access to.</param>
    void GrantPrivateKeyAccess(string thumbprint, string identityReference);
}
