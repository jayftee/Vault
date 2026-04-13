namespace Vault.Core.Contracts;

public sealed record ReaderGroupResolution(bool IsSuccess, string? ReaderSid, string? Error)
{
    public static ReaderGroupResolution Success(string? readerSid) => new(true, readerSid, null);

    public static ReaderGroupResolution Failure(string error) => new(false, null, error);
}
