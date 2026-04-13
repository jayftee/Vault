// <copyright file="TestbenchVaultServiceTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;

using Microsoft.Extensions.Options;

using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.Command.Services;
using Vault.Command.Test.Fakes;
using Vault.Core.Contracts.Cqrs;
using Vault.Crypto.Dtos;
using Vault.Crypto.Interfaces;
using Vault.Crypto.Services;

namespace Vault.Command.Test.Services;

public class TestbenchVaultServiceTests
{
    [Fact]
    public async Task RunAsync_WithNullDto_ReturnsValidationError()
    {
        var service = CreateService();

        var result = await service.RunAsync(null!, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    public async Task RunAsync_WithBlankVaultName_ReturnsValidationError(string name)
    {
        var service = CreateService();
        var dto = new TestbenchVaultDto(name, "S-1-5-32-544", "S-1-5-32-545", "S-1-5-32-546");

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    public async Task RunAsync_WithBlankOwnerSid_ReturnsValidationError(string ownerSid)
    {
        var service = CreateService();
        var dto = new TestbenchVaultDto("bench-vault", ownerSid, "S-1-5-32-545", "S-1-5-32-546");

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    public async Task RunAsync_WithBlankContributorSid_ReturnsValidationError(string contributorSid)
    {
        var service = CreateService();
        var dto = new TestbenchVaultDto("bench-vault", "S-1-5-32-544", contributorSid, "S-1-5-32-546");

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    public async Task RunAsync_WithBlankReaderSid_ReturnsValidationError(string readerSid)
    {
        var service = CreateService();
        var dto = new TestbenchVaultDto("bench-vault", "S-1-5-32-544", "S-1-5-32-545", readerSid);

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Fact]
    public async Task RunAsync_WhenVaultAlreadyExists_ReturnsConflict()
    {
        var existingVault = new Vault.Data.Models.Vault(
            Guid.NewGuid(),
            "bench-vault",
            "existing",
            "S-1-5-32-544",
            "S-1-5-32-545",
            false,
            "system",
            DateTime.UtcNow,
            "system",
            DateTime.UtcNow);
        var vaultRepo = new FakeVaultRepository([existingVault]);
        var service = CreateService(vaultRepo: vaultRepo);

        var result = await service.RunAsync(ValidDto(), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Conflict, result);
    }

    [Fact]
    public async Task RunAsync_WithValidDto_ReturnsSuccess()
    {
        var service = CreateService();

        var result = await service.RunAsync(ValidDto(), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
    }

    [Fact]
    public async Task RunAsync_WithValidDto_CreatesOneVault()
    {
        var vaultRepo = new FakeVaultRepository();
        var service = CreateService(vaultRepo: vaultRepo);

        await service.RunAsync(ValidDto(), CancellationToken.None);

        Assert.Single(vaultRepo.Vaults);
    }

    [Fact]
    public async Task RunAsync_WithValidDto_CreatesVaultWithCorrectName()
    {
        var vaultRepo = new FakeVaultRepository();
        var service = CreateService(vaultRepo: vaultRepo);

        await service.RunAsync(ValidDto("bench-vault"), CancellationToken.None);

        Assert.Equal("bench-vault", vaultRepo.Vaults[0].VaultName);
    }

    [Fact]
    public async Task RunAsync_WithValidDto_CreatesOneVaultKey()
    {
        var keyRepo = new FakeVaultKeyRepository();
        var service = CreateService(keyRepo: keyRepo);

        await service.RunAsync(ValidDto(), CancellationToken.None);

        Assert.Single(keyRepo.Keys);
    }

    [Fact]
    public async Task RunAsync_WithValidDto_VaultKeyIsActive()
    {
        var keyRepo = new FakeVaultKeyRepository();
        var service = CreateService(keyRepo: keyRepo);

        await service.RunAsync(ValidDto(), CancellationToken.None);

        Assert.True(keyRepo.Keys[0].IsActive);
    }

    [Fact]
    public async Task RunAsync_WithValidDto_InstallsCertificate()
    {
        var certManager = new FakeCertificateManager();
        var service = new TestbenchVaultService(
            certManager,
            new FakeVaultRepository(),
            new FakeVaultKeyRepository(),
            new FakeSecretRepository(),
            new FakeSecretCryptoService(),
            new FakeTransactionCoordinator(),
            new FakeAuditSink(),
            new FakeRequestCorrelation());

        await service.RunAsync(ValidDto(), CancellationToken.None);

        Assert.Equal(1, certManager.InstallCallCount);
    }

    [Fact]
    public async Task RunAsync_WithValidDto_Creates100Secrets()
    {
        var secretRepo = new FakeSecretRepository();
        var service = CreateService(secretRepo: secretRepo);

        await service.RunAsync(ValidDto(), CancellationToken.None);

        Assert.Equal(TestbenchVaultService.SecretCount, secretRepo.Secrets.Count);
    }

    [Fact]
    public async Task RunAsync_WithValidDto_SecretsHaveExpectedNames()
    {
        var secretRepo = new FakeSecretRepository();
        var service = CreateService(secretRepo: secretRepo);

        await service.RunAsync(ValidDto(), CancellationToken.None);

        Assert.Equal("bench-secret-001", secretRepo.Secrets[0].SecretName);
        Assert.Equal("bench-secret-100", secretRepo.Secrets[99].SecretName);
    }

    [Fact]
    public async Task RunAsync_WithValidDto_SecretsHaveReaderSid()
    {
        var secretRepo = new FakeSecretRepository();
        var service = CreateService(secretRepo: secretRepo);

        await service.RunAsync(ValidDto(), CancellationToken.None);

        Assert.All(secretRepo.Secrets, s => Assert.Equal("S-1-5-32-546", s.ReaderSid));
    }

    [Fact]
    public async Task RunAsync_WithValidDto_EncryptsEachSecret()
    {
        var cryptoService = new FakeSecretCryptoService();
        var service = CreateService(cryptoService: cryptoService);

        await service.RunAsync(ValidDto(), CancellationToken.None);

        Assert.Equal(TestbenchVaultService.SecretCount, cryptoService.EncryptCallCount);
    }

    [Fact]
    public async Task RunAsync_WithValidDto_RoundTripsGeneratedCertificate_AndValidatesProperties()
    {
        var certManager = new RecordingCertificateManager();
        var vaultRepo = new FakeVaultRepository();
        var keyRepo = new FakeVaultKeyRepository();

        var service = new TestbenchVaultService(
            certManager,
            vaultRepo,
            keyRepo,
            new FakeSecretRepository(),
            new FakeSecretCryptoService(),
            new FakeTransactionCoordinator(),
            new FakeAuditSink(),
            new FakeRequestCorrelation());

        var dto = ValidDto("bench-roundtrip");

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
        Assert.NotNull(certManager.Captured);
        Assert.Single(vaultRepo.Vaults);
        Assert.Single(keyRepo.Keys);

        var captured = certManager.Captured!;
        var createdKey = keyRepo.Keys[0];

        Assert.Contains($"CN=Vault: {dto.VaultName}", captured.Subject, StringComparison.Ordinal);
        Assert.Contains("O=Vault System", captured.Subject, StringComparison.Ordinal);
        Assert.Contains("OU=Key Encryption", captured.Subject, StringComparison.Ordinal);
        Assert.True(captured.HasPrivateKey);
        Assert.Equal(2048, captured.KeySizeInBits);
        Assert.True(captured.NotBeforeUtc <= DateTimeOffset.UtcNow);
        Assert.True(captured.NotAfterUtc > DateTimeOffset.UtcNow);
        Assert.True(captured.NotAfterUtc - captured.NotBeforeUtc >= TimeSpan.FromDays(364));

        Assert.Equal(captured.Thumbprint, createdKey.Thumbprint);
        Assert.Equal(captured.CertificateBindingId, createdKey.BindingId);
        Assert.Equal(captured.CertificateBindingId, captured.ExtractedBindingId);
    }

    [Fact]
    public async Task RunAsync_FullRoundTrip_InstallsToStore_AndValidatesExtractedCertificateContent()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var vaultName = $"bench-rt-{Guid.NewGuid():N}"[..24];
        var keyRepo = new FakeVaultKeyRepository();

        var certificateManager = new ProbingCertificateManager(
            new CertificateManager("1.3.6.1.4.1.99999.1.1", "Vault Certificate"));

        var cryptoOptions = Options.Create(new Vault.Crypto.Models.CryptoServiceOptions
        {
            VaultCertificateOid = "1.3.6.1.4.1.99999.1.1",
            VaultCertificateFriendlyName = "Vault Certificate",
            PrivateKeyGrantIdentity = WindowsIdentity.GetCurrent().Name,
            EnableRevocationCheck = false,
            CacheExpiration = TimeSpan.FromMinutes(60),
        });

        var service = new TestbenchVaultService(
            certificateManager,
            new FakeVaultRepository(),
            keyRepo,
            new FakeSecretRepository(),
            new FakeSecretCryptoService(),
            new FakeTransactionCoordinator(),
            new FakeAuditSink(),
            new FakeRequestCorrelation(),
            cryptoOptions);

        string? thumbprint = null;
        try
        {
            var result = await service.RunAsync(ValidDto(vaultName), CancellationToken.None);

            Assert.Equal((int)ExitCodes.Success, result);
            Assert.Single(keyRepo.Keys);

            var createdKey = keyRepo.Keys[0];
            thumbprint = createdKey.Thumbprint;

            Assert.Equal(1, certificateManager.GrantCallCount);
            Assert.Equal(createdKey.Thumbprint, certificateManager.LastGrantThumbprint);
            Assert.Equal(WindowsIdentity.GetCurrent().Name, certificateManager.LastGrantIdentity);

            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly);
            var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false);
            Assert.Single(found);

            var cert = found[0];

            Assert.Equal(thumbprint, cert.Thumbprint);
            Assert.Contains($"CN=Vault: {vaultName}", cert.Subject, StringComparison.Ordinal);
            Assert.True(cert.HasPrivateKey);
            Assert.True(cert.NotBefore <= DateTime.Now);
            Assert.True(cert.NotAfter > DateTime.Now);

            using var rsa = cert.GetRSAPublicKey();
            Assert.NotNull(rsa);
            Assert.Equal(2048, rsa.KeySize);

            var keyUsage = cert.Extensions.OfType<X509KeyUsageExtension>().Single();
            Assert.True(keyUsage.Critical);
            Assert.True(keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyEncipherment));
            Assert.True(keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.DataEncipherment));

            var eku = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single();
            Assert.Contains(eku.EnhancedKeyUsages.Cast<Oid>(), oid => oid.Value == "1.3.6.1.4.1.99999.1.1");

            var sanExt = cert.Extensions.Cast<X509Extension>().Single(e => e.Oid?.Value == "2.5.29.17");
            Assert.Contains($"DNS Name={vaultName.ToLowerInvariant()}.vault.internal", sanExt.Format(true), StringComparison.OrdinalIgnoreCase);

            var basicConstraints = cert.Extensions.OfType<X509BasicConstraintsExtension>().Single();
            Assert.True(basicConstraints.Critical);
            Assert.False(basicConstraints.CertificateAuthority);

            var bindingExt = cert.Extensions.Cast<X509Extension>().Single(e => e.Oid?.Value == "1.3.6.1.4.1.99999.1.2");
            Assert.Equal(createdKey.BindingId, ExtractBindingId(bindingExt.RawData));

            Assert.Equal(vaultName, certificateManager.GetVaultNameFromCertificate(thumbprint));
            Assert.True(certificateManager.IsVaultCertificate(thumbprint));

            var listed = certificateManager.ListVaultCertificates(StoreName.My, 1000);
            Assert.Contains(listed, c => string.Equals(c.Thumbprint, thumbprint, StringComparison.OrdinalIgnoreCase));

            certificateManager.ValidateVaultCertificate(thumbprint);
        }
        catch (CryptographicException ex) when (ex.Message.Contains("Access is denied", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }
        finally
        {
            if (!string.IsNullOrWhiteSpace(thumbprint))
            {
                try
                {
                    certificateManager.RemoveCertificate(thumbprint);
                }
                catch
                {
                    // Best-effort cleanup for machine-store integration test.
                }
            }
        }
    }

    [Fact]
    public async Task RunAsync_WithValidDto_SecretsLinkedToCreatedVault()
    {
        var vaultRepo = new FakeVaultRepository();
        var secretRepo = new FakeSecretRepository();
        var service = CreateService(vaultRepo: vaultRepo, secretRepo: secretRepo);

        await service.RunAsync(ValidDto(), CancellationToken.None);

        var createdVaultId = vaultRepo.Vaults[0].VaultId;
        Assert.All(secretRepo.Secrets, s => Assert.Equal(createdVaultId, s.VaultId));
    }

    [Fact]
    public async Task RunAsync_OnSuccess_WritesAudit()
    {
        var auditSink = new FakeAuditSink();
        var service = CreateService(auditSink: auditSink);

        await service.RunAsync(ValidDto(), CancellationToken.None);

        Assert.Single(auditSink.Entries);
        var entry = auditSink.Entries[0];
        Assert.Equal("vault.testbench", entry.Operation);
        Assert.True(entry.Success);
        Assert.Equal(201, entry.StatusCode);
    }

    [Fact]
    public async Task RunAsync_WhenAuditSinkThrows_StillReturnsSuccess()
    {
        var service = new TestbenchVaultService(
            new FakeCertificateManager(),
            new FakeVaultRepository(),
            new FakeVaultKeyRepository(),
            new FakeSecretRepository(),
            new FakeSecretCryptoService(),
            new FakeTransactionCoordinator(),
            new ThrowingAuditSink(),
            new FakeRequestCorrelation());

        var result = await service.RunAsync(ValidDto(), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
    }

    [Fact]
    public async Task RunAsync_InstallsCertificateBeforeDatabaseCommit()
    {
        var events = new List<string>();

        var certManager = new FakeCertificateManager();
        certManager.OnInstall = () => events.Add("Install");

        var txCoordinator = new OrderRecordingTransactionCoordinator(events);

        var service = new TestbenchVaultService(
            certManager,
            new FakeVaultRepository(),
            new FakeVaultKeyRepository(),
            new FakeSecretRepository(),
            new FakeSecretCryptoService(),
            txCoordinator,
            new FakeAuditSink(),
            new FakeRequestCorrelation());

        var result = await service.RunAsync(ValidDto(), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
        var commitIndex = events.IndexOf("Commit");
        var installIndex = events.IndexOf("Install");
        Assert.True(commitIndex >= 0, "CommitAsync was never called.");
        Assert.True(installIndex >= 0, "InstallCertificate was never called.");
        Assert.True(
            installIndex < commitIndex,
            $"InstallCertificate (index {installIndex}) must occur before CommitAsync (index {commitIndex}).");
    }

    [Fact]
    public async Task RunAsync_WhenCommitFails_RemovesCertificateFromStore()
    {
        var certManager = new FakeCertificateManager();
        var removedThumbprints = new List<string>();
        certManager.OnRemove = thumbprint => removedThumbprints.Add(thumbprint);

        var txCoordinator = new ThrowingCommitTransactionCoordinator();

        var service = new TestbenchVaultService(
            certManager,
            new FakeVaultRepository(),
            new FakeVaultKeyRepository(),
            new FakeSecretRepository(),
            new FakeSecretCryptoService(),
            txCoordinator,
            new FakeAuditSink(),
            new FakeRequestCorrelation());

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => service.RunAsync(ValidDto(), CancellationToken.None));

        Assert.Single(removedThumbprints);
        Assert.Equal(1, certManager.InstallCallCount);
    }

    private static TestbenchVaultService CreateService(
    FakeVaultRepository? vaultRepo = null,
    FakeVaultKeyRepository? keyRepo = null,
    FakeSecretRepository? secretRepo = null,
    FakeSecretCryptoService? cryptoService = null,
    FakeAuditSink? auditSink = null) =>
    new(
        new FakeCertificateManager(),
        vaultRepo ?? new FakeVaultRepository(),
        keyRepo ?? new FakeVaultKeyRepository(),
        secretRepo ?? new FakeSecretRepository(),
        cryptoService ?? new FakeSecretCryptoService(),
        new FakeTransactionCoordinator(),
        auditSink ?? new FakeAuditSink(),
        new FakeRequestCorrelation());

    private static TestbenchVaultDto ValidDto(string vaultName = "bench-vault") =>
        new(
            vaultName,
            "S-1-5-32-544",
            "S-1-5-32-545",
            "S-1-5-32-546");

    private static Guid ExtractBindingId(byte[] rawData)
    {
        if (rawData.Length == 16)
        {
            return new Guid(rawData);
        }

        if (rawData.Length == 18 && rawData[0] == 0x04 && rawData[1] == 0x10)
        {
            var guidBytes = rawData.Skip(2).Take(16).ToArray();
            return new Guid(guidBytes);
        }

        throw new InvalidOperationException("Certificate binding extension did not contain a 16-byte GUID payload.");
    }

    private sealed class OrderRecordingTransactionCoordinator(List<string> events) : ITransactionCoordinator
    {
        public Task<ITransactionHandle> BeginAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<ITransactionHandle>(new Handle(events));

        private sealed class Handle(List<string> events) : ITransactionHandle
        {
            public Task CommitAsync(CancellationToken cancellationToken = default)
            {
                events.Add("Commit");
                return Task.CompletedTask;
            }

            public Task RollbackAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }

    private sealed class ThrowingCommitTransactionCoordinator : ITransactionCoordinator
    {
        public Task<ITransactionHandle> BeginAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<ITransactionHandle>(new Handle());

        private sealed class Handle : ITransactionHandle
        {
            public Task CommitAsync(CancellationToken cancellationToken = default)
                => throw new InvalidOperationException("Simulated commit failure.");

            public Task RollbackAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }

    private sealed class RecordingCertificateManager : ICertificateManager
    {
        private const string VaultCertificateOid = "1.3.6.1.4.1.99999.1.1";
        private const string VaultCertificateFriendlyName = "Vault Certificate";
        private const string CertificateBindingIdOid = "1.3.6.1.4.1.99999.1.2";

        private readonly CertificateManager _inner = new(VaultCertificateOid, VaultCertificateFriendlyName);

        public CapturedCertificate? Captured { get; private set; }

        public VaultCertificateResult CreateVaultCertificate(VaultCertificateOptions options)
        {
            var result = _inner.CreateVaultCertificate(options);

            Guid? extractedBindingId = null;
            var bindingExtension = result.Certificate.Extensions
                .Cast<System.Security.Cryptography.X509Certificates.X509Extension>()
                .FirstOrDefault(e => e.Oid?.Value == CertificateBindingIdOid);

            if (bindingExtension is not null && bindingExtension.RawData.Length == 16)
            {
                extractedBindingId = new Guid(bindingExtension.RawData);
            }

            Captured = new CapturedCertificate(
                result.Thumbprint,
                result.Certificate.Subject,
                result.Certificate.HasPrivateKey,
                result.KeySizeInBits,
                result.NotBefore.ToUniversalTime(),
                result.NotAfter.ToUniversalTime(),
                result.CertificateBindingId,
                extractedBindingId);

            return result;
        }

        public void InstallCertificate(System.Security.Cryptography.X509Certificates.X509Certificate2 certificate, System.Security.Cryptography.X509Certificates.StoreName storeName = System.Security.Cryptography.X509Certificates.StoreName.My, bool validateAsVaultCertificate = false)
        {
            // No-op for deterministic test execution; this test validates generation properties.
        }

        public void ExportCertificateToPfx(string thumbprint, string outputPath, string password)
            => throw new NotSupportedException();

        public string ImportCertificateFromPfx(string pfxPath, string password, System.Security.Cryptography.X509Certificates.StoreName storeName = System.Security.Cryptography.X509Certificates.StoreName.My, bool markKeyAsExportable = false)
            => throw new NotSupportedException();

        public void ValidateVaultCertificate(string thumbprint)
            => throw new NotSupportedException();

        public void RemoveCertificate(string thumbprint, System.Security.Cryptography.X509Certificates.StoreName storeName = System.Security.Cryptography.X509Certificates.StoreName.My)
        {
        }

        public void GrantPrivateKeyAccess(string thumbprint, string identityReference)
        {
        }

        public List<VaultCertificateInfo> ListVaultCertificates(System.Security.Cryptography.X509Certificates.StoreName storeName = System.Security.Cryptography.X509Certificates.StoreName.My, int maxResults = 1000)
            => throw new NotSupportedException();

        public string? GetVaultNameFromCertificate(string thumbprint)
            => null;

        public bool IsVaultCertificate(string thumbprint)
            => false;
    }

    private sealed record CapturedCertificate(
        string Thumbprint,
        string Subject,
        bool HasPrivateKey,
        int KeySizeInBits,
        DateTimeOffset NotBeforeUtc,
        DateTimeOffset NotAfterUtc,
        Guid CertificateBindingId,
        Guid? ExtractedBindingId);

    private sealed class ProbingCertificateManager(ICertificateManager inner) : ICertificateManager
    {
        public int GrantCallCount { get; private set; }

        public string? LastGrantThumbprint { get; private set; }

        public string? LastGrantIdentity { get; private set; }

        public VaultCertificateResult CreateVaultCertificate(VaultCertificateOptions options) => inner.CreateVaultCertificate(options);

        public void InstallCertificate(X509Certificate2 certificate, StoreName storeName = StoreName.My, bool validateAsVaultCertificate = false)
            => inner.InstallCertificate(certificate, storeName, validateAsVaultCertificate);

        public void ExportCertificateToPfx(string thumbprint, string outputPath, string password)
            => inner.ExportCertificateToPfx(thumbprint, outputPath, password);

        public string ImportCertificateFromPfx(string pfxPath, string password, StoreName storeName = StoreName.My, bool markKeyAsExportable = false)
            => inner.ImportCertificateFromPfx(pfxPath, password, storeName, markKeyAsExportable);

        public void ValidateVaultCertificate(string thumbprint)
            => inner.ValidateVaultCertificate(thumbprint);

        public void RemoveCertificate(string thumbprint, StoreName storeName = StoreName.My)
            => inner.RemoveCertificate(thumbprint, storeName);

        public List<VaultCertificateInfo> ListVaultCertificates(StoreName storeName = StoreName.My, int maxResults = 1000)
            => inner.ListVaultCertificates(storeName, maxResults);

        public string? GetVaultNameFromCertificate(string thumbprint)
            => inner.GetVaultNameFromCertificate(thumbprint);

        public bool IsVaultCertificate(string thumbprint)
            => inner.IsVaultCertificate(thumbprint);

        public void GrantPrivateKeyAccess(string thumbprint, string identityReference)
        {
            GrantCallCount++;
            LastGrantThumbprint = thumbprint;
            LastGrantIdentity = identityReference;
            inner.GrantPrivateKeyAccess(thumbprint, identityReference);
        }
    }
}
