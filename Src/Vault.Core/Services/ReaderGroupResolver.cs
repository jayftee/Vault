using Vault.Core.Contracts;

namespace Vault.Core.Services;

public sealed class ReaderGroupResolver(IActiveDirectoryService activeDirectoryService, IGroupSidLookup groupSidLookup) : IReaderGroupResolver
{
    public ReaderGroupResolution Resolve(string? readerGroup)
    {
        if (string.IsNullOrWhiteSpace(readerGroup))
        {
            return ReaderGroupResolution.Success(null);
        }

        if (activeDirectoryService.TryNormalizeSid(readerGroup, out var normalizedReaderSid, out _))
        {
            return ReaderGroupResolution.Success(normalizedReaderSid);
        }

        if (!groupSidLookup.TryResolveSid(readerGroup.Trim(), out var resolvedSid, out var resolveError))
        {
            return ReaderGroupResolution.Failure(resolveError ?? "Reader group could not be resolved to SID.");
        }

        if (!activeDirectoryService.TryNormalizeSid(resolvedSid, out normalizedReaderSid, out var normalizeError))
        {
            return ReaderGroupResolution.Failure(normalizeError ?? "Resolved SID is invalid.");
        }

        return ReaderGroupResolution.Success(normalizedReaderSid);
    }
}
