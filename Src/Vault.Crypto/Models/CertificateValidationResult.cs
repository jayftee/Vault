// <copyright file="CertificateValidationResult.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Crypto.Enums;

namespace Vault.Crypto.Models;

/// <summary>
/// Represents the outcome of a certificate validation performed by
/// <see cref="Services.CertificateValidator.Validate"/>. The result never disposes the
/// certificate — ownership stays with the caller.
/// </summary>
internal sealed class CertificateValidationResult
{
    private CertificateValidationResult(CertificateValidationFailure? failureReason, int keySizeBits)
    {
        FailureReason = failureReason;
        KeySizeBits = keySizeBits;
    }

    /// <summary>
    /// Gets a value indicating whether the certificate passed all validation checks.
    /// </summary>
    public bool IsValid => FailureReason is null;

    /// <summary>
    /// Gets the reason the certificate failed validation, or <see langword="null"/> if it passed.
    /// </summary>
    public CertificateValidationFailure? FailureReason { get; }

    /// <summary>
    /// Gets the RSA public key size in bits, or 0 if the key could not be read.
    /// </summary>
    public int KeySizeBits { get; }

    /// <summary>
    /// Creates a successful validation result.
    /// </summary>
    /// <param name="keySizeBits">The RSA public key size in bits.</param>
    /// <returns>A passing <see cref="CertificateValidationResult"/>.</returns>
    internal static CertificateValidationResult Success(int keySizeBits) =>
        new(null, keySizeBits);

    /// <summary>
    /// Creates a failed validation result.
    /// </summary>
    /// <param name="failure">The reason the certificate failed validation.</param>
    /// <param name="keySizeBits">The RSA public key size in bits (0 if unknown).</param>
    /// <returns>A failing <see cref="CertificateValidationResult"/>.</returns>
    internal static CertificateValidationResult Failure(CertificateValidationFailure failure, int keySizeBits = 0) =>
        new(failure, keySizeBits);
}
