using System.Reflection;
using System.Text;

using Vault.Core.Services;
using Vault.Crypto.Dtos;
using Vault.Crypto.Interfaces;
using Vault.Common.Security;

namespace Vault.Core.Test;

public class SecretCryptoServiceTests
{
    [Fact]
    public async Task EncryptAsync_MapsPayloadToEncryptedSecretMaterial()
    {
        var fakeCrypto = new FakeCryptoService
        {
            EncryptResult = new EncryptedPayload("thumb", Guid.NewGuid(), new byte[] { 10, 11 }, new byte[] { 20, 21 }, new byte[] { 30, 31 }),
        };

        var service = new SecretCryptoService(fakeCrypto);
        var result = await service.EncryptAsync("my-secret", "thumb", Guid.NewGuid());

        Assert.Equal([30, 31], result.Ciphertext);
        Assert.Equal([20, 21], result.Nonce);
        Assert.Equal([10, 11], result.EncryptedDek);
    }

    [Fact]
    public async Task DecryptAsync_ReturnsSelfDestructSecret_WithCorrectBytes()
    {
        var expected = Encoding.UTF8.GetBytes("decrypted-value");
        var fakeCrypto = new FakeCryptoService
        {
            DecryptResult = CreatePlaintext(expected.ToArray()),
        };

        var service = new SecretCryptoService(fakeCrypto);
        using var result = await service.DecryptAsync("thumb", Guid.NewGuid(), [1], [2], [3]);

        string? received = null;
        result.ConsumeBytes(span => received = Encoding.UTF8.GetString(span));

        Assert.Equal("decrypted-value", received);
    }

    [Fact]
    public async Task DecryptAsync_BufferIsZeroedAfterConsume()
    {
        var data = Encoding.UTF8.GetBytes("decrypted-value");
        var fakeCrypto = new FakeCryptoService
        {
            DecryptResult = CreatePlaintext(data, out var backingArray),
        };

        var service = new SecretCryptoService(fakeCrypto);
        using var result = await service.DecryptAsync("thumb", Guid.NewGuid(), [1], [2], [3]);

        result.ConsumeBytes(_ => { });

        Assert.All(backingArray, b => Assert.Equal(0, b));
    }

    private sealed class FakeCryptoService : ICryptoService
    {
        public EncryptedPayload EncryptResult { get; set; } = new("thumb", Guid.NewGuid(), new byte[] { 1 }, new byte[] { 2 }, new byte[] { 3 });

        public SelfDestructSecret DecryptResult { get; set; } = CreateDefaultDecryptResult();

        public Task<SelfDestructSecret> DecryptAsync(EncryptedPayload payload, CancellationToken cancellationToken = default)
            => Task.FromResult(DecryptResult);

        public Task<SelfDestructSecret> DecryptAsync(string thumbprint, Guid certificateBindingId, byte[] encryptedDek, byte[] nonce, byte[] ciphertext, CancellationToken cancellationToken = default)
            => Task.FromResult(DecryptResult);

        public Task<EncryptedPayload> EncryptAsync(byte[] plaintext, string thumbprint, Guid certificateBindingId, CancellationToken cancellationToken = default)
            => Task.FromResult(EncryptResult);

        public void InvalidateKeyCache(string thumbprint) { }

        public void Dispose() { }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;

        private static SelfDestructSecret CreateDefaultDecryptResult()
        {
            var buffer = new PinnedBuffer<byte>(1);
            buffer.Span[0] = (byte)'x';
            return new SelfDestructSecret(buffer);
        }
    }

    private static SelfDestructSecret CreatePlaintext(byte[] source)
    {
        var buffer = new PinnedBuffer<byte>(source.Length);
        source.CopyTo(buffer.Span);
        return new SelfDestructSecret(buffer);
    }

    private static SelfDestructSecret CreatePlaintext(byte[] source, out byte[] backingArray)
    {
        var buffer = new PinnedBuffer<byte>(source.Length);
        source.CopyTo(buffer.Span);
        backingArray = GetBackingArray(buffer);
        return new SelfDestructSecret(buffer);
    }

    private static byte[] GetBackingArray(PinnedBuffer<byte> buffer)
    {
        var field = typeof(PinnedBuffer<byte>).GetField("_buffer", BindingFlags.NonPublic | BindingFlags.Instance)!;
        return (byte[])field.GetValue(buffer)!;
    }
}
