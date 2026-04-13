// <copyright file="FakeSecretCryptoService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Text;

using Vault.Common.Security;
using Vault.Core.Contracts;
using Vault.Core.Models;

namespace Vault.Command.Test.Fakes;

/// <summary>
/// Configurable test double for <see cref="ISecretCryptoService"/>.
/// </summary>
internal sealed class FakeSecretCryptoService : ISecretCryptoService
{
    private readonly byte[] _ciphertext;
    private readonly byte[] _nonce;
    private readonly byte[] _encryptedDek;
    private readonly string _decryptReturnValue;

    public FakeSecretCryptoService(
        byte[]? ciphertext = null,
        byte[]? nonce = null,
        byte[]? encryptedDek = null,
        string? decryptReturnValue = null)
    {
        _ciphertext = ciphertext ?? [0x01, 0x02, 0x03];
        _nonce = nonce ?? [0x04, 0x05, 0x06];
        _encryptedDek = encryptedDek ?? [0x07, 0x08, 0x09];
        _decryptReturnValue = decryptReturnValue ?? "test-plaintext";
    }

    public int EncryptCallCount { get; private set; }

    public int DecryptCallCount { get; private set; }

    /// <summary>Gets or sets a value indicating whether <see cref="DecryptAsync"/> should throw.</summary>
    public bool DecryptShouldThrow { get; set; }

    public Task<EncryptedSecretMaterial> EncryptAsync(
        string plaintext,
        string thumbprint,
        Guid certificateBindingId,
        CancellationToken cancellationToken = default)
    {
        EncryptCallCount++;
        return Task.FromResult(new EncryptedSecretMaterial(_ciphertext, _nonce, _encryptedDek));
    }

    public Task<SelfDestructSecret> DecryptAsync(
        string thumbprint,
        Guid certificateBindingId,
        byte[] encryptedDek,
        byte[] nonce,
        byte[] ciphertext,
        CancellationToken cancellationToken = default)
    {
        DecryptCallCount++;

        if (DecryptShouldThrow)
        {
            throw new InvalidOperationException("Simulated decrypt failure.");
        }

        var bytes = Encoding.UTF8.GetBytes(_decryptReturnValue);
        var buffer = new PinnedBuffer<byte>(bytes.Length);
        bytes.AsSpan().CopyTo(buffer.Span);
        return Task.FromResult(new SelfDestructSecret(buffer));
    }
}
