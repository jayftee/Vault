// <copyright file="CertificateHelper.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Globalization;
using System.Security.Cryptography.X509Certificates;

using Microsoft.Extensions.Logging;
using Vault.GuardClauses;

namespace Vault.Crypto.Services;

/// <summary>
/// Provides helper methods for certificate operations.
/// </summary>
internal static class CertificateHelper
{
    /// <summary>
    /// Length of a GUID in bytes (RC-014).
    /// </summary>
    internal const int GuidByteLength = 16;

    /// <summary>
    /// Custom OID for identifying Vault-generated certificates.
    /// </summary>
    internal const string VaultCertificateOid = "1.3.6.1.4.1.99999.1.1";

    /// <summary>
    /// Custom OID for Certificate Binding Identifier extension.
    /// </summary>
    internal const string CertificateBindingIdOid = "1.3.6.1.4.1.99999.1.2";

    /// <summary>
    /// Length of a SHA-1 hash in hexadecimal characters (RC-014).
    /// </summary>
    private const int Sha1HexLength = 40;

    /// <summary>
    /// Normalizes a certificate thumbprint by removing spaces and converting to uppercase.
    /// This ensures consistent thumbprint comparison across different input formats.
    /// Validates that the thumbprint is exactly 40 hexadecimal characters (SHA-1 hash format).
    /// </summary>
    /// <param name="thumbprint">The thumbprint to normalize.</param>
    /// <returns>The normalized thumbprint (uppercase, no spaces).</returns>
    /// <exception cref="ArgumentException">Thrown when thumbprint is not valid SHA-1 format (40 hex chars).</exception>
    /// <remarks>
    /// Examples:
    /// - "AA BB CC DD 11 22 33 44..." → "AABBCCDD1122334..." (40 chars)
    /// - "aabbccdd1122334..." → "AABBCCDD1122334..." (uppercase)
    /// - "AABBCCDD1122334..." → "AABBCCDD1122334..." (no change).
    /// </remarks>
    public static string NormalizeThumbprint(string thumbprint)
    {
        Guard.Against.NullOrWhiteSpace(thumbprint, nameof(thumbprint));

        // VCS-028: Strip all Unicode whitespace categories (not just ASCII space U+0020).
        // Also strip Unicode Format characters (category Cf, e.g. U+200B zero-width space)
        // which char.IsWhiteSpace does not classify as whitespace but are invisible to users
        // and can be embedded to smuggle non-hex codepoints past length validation.
        var normalized = new string(
            thumbprint.Where(c => !char.IsWhiteSpace(c) && char.GetUnicodeCategory(c) != UnicodeCategory.Format).ToArray()).ToUpperInvariant();

        // VCS-083: Perform both length and hex validation without short-circuiting so that
        // an attacker cannot distinguish "wrong length" from "invalid hex" via timing.
        bool lengthOk = normalized.Length == Sha1HexLength;
        bool hexOk = IsValidHexString(normalized);

        if (!lengthOk || !hexOk)
        {
            throw new ArgumentException(
                "Thumbprint is not a valid SHA-1 format.",
                nameof(thumbprint));
        }

        return normalized;
    }

    /// <summary>
    /// Extracts the Certificate Binding Identifier (GUID) from a certificate's custom extension.
    /// </summary>
    /// <param name="certificate">The certificate to extract the binding ID from.</param>
    /// <param name="logger">
    /// Optional logger for recording warnings when the extension is malformed or unparseable.
    /// When <see langword="null"/> warnings are silently suppressed.
    /// </param>
    /// <returns>The certificate binding ID, or null if the extension is not present or malformed.</returns>
    /// <remarks>
    /// The Certificate Binding Identifier is stored in OID 1.3.6.1.4.1.99999.1.2.
    /// This provides cryptographic binding between a certificate and a specific vault,
    /// preventing unauthorized use of rogue certificates.
    /// </remarks>
    public static Guid? ExtractCertificateBindingId(X509Certificate2 certificate, ILogger? logger = null)
    {
        Guard.Against.Null(certificate, nameof(certificate));

        var extension = certificate.Extensions
            .Cast<X509Extension>()
            .FirstOrDefault(e => e.Oid?.Value == CertificateBindingIdOid);

        if (extension == null)
        {
            return null; // Certificate doesn't have binding ID extension
        }

        try
        {
            if (extension.RawData.Length != GuidByteLength)
            {
                // VCS-029: Use structured ILogger so this warning survives in release builds.
                // IL-007: Do not log actual or expected byte lengths — they leak extension size
                // to anyone with access to logs if an attacker installs a crafted certificate.
                logger?.LogWarning("Certificate binding ID extension has unexpected length. Extension data may be corrupted or crafted by an attacker.");

                return null; // Malformed extension
            }

            // Extension stores the GUID as raw bytes (16 bytes)
            return new Guid(extension.RawData);
        }
        catch (Exception ex)
        {
            // VCS-029: Use structured ILogger so this warning survives in release builds.
            logger?.LogWarning(
                "Failed to parse Certificate Binding ID extension: {ExceptionType}.",
                ex.GetType().Name);

            return null; // Failed to parse GUID
        }
    }

    /// <summary>
    /// Validates that a string contains only valid hexadecimal characters (0-9, A-F).
    /// VCS-083: Iterates every character without short-circuiting to prevent timing
    /// side-channel leakage of which character position is invalid.
    /// </summary>
    /// <param name="value">The string to validate.</param>
    /// <returns>True if all characters are valid hex, false otherwise.</returns>
    private static bool IsValidHexString(string value)
    {
        bool valid = true;

        foreach (char c in value)
        {
            valid &= (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F');
        }

        return valid;
    }
}
