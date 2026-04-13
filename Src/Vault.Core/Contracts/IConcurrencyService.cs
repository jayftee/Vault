namespace Vault.Core.Contracts;

public interface IConcurrencyService
{
    bool TryParseVersion(string etag, out byte[] version);

    bool IsMatch(string ifMatch, byte[] currentVersion);

    string CreateWeakEtag(byte[] version);
}
