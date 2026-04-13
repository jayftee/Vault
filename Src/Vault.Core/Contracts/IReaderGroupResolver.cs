namespace Vault.Core.Contracts;

public interface IReaderGroupResolver
{
    ReaderGroupResolution Resolve(string? readerGroup);
}
