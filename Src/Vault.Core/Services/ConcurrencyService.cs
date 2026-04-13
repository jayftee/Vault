using System.Text.RegularExpressions;

using Vault.Core.Contracts;

namespace Vault.Core.Services;

public sealed partial class ConcurrencyService : IConcurrencyService
{
    [GeneratedRegex("^(?:W/)?\"([^\"]+)\"$", RegexOptions.Compiled | RegexOptions.CultureInvariant)]
    private static partial Regex EtagRegex();

    public bool TryParseVersion(string etag, out byte[] version)
    {
        version = [];

        if (string.IsNullOrWhiteSpace(etag))
        {
            return false;
        }

        var match = EtagRegex().Match(etag.Trim());
        if (!match.Success)
        {
            return false;
        }

        try
        {
            version = Convert.FromBase64String(match.Groups[1].Value);
            return version.Length > 0;
        }
        catch (FormatException)
        {
            version = [];
            return false;
        }
    }

    public bool IsMatch(string ifMatch, byte[] currentVersion)
    {
        ArgumentNullException.ThrowIfNull(currentVersion);

        if (!TryParseVersion(ifMatch, out var requestedVersion))
        {
            return false;
        }

        return requestedVersion.AsSpan().SequenceEqual(currentVersion);
    }

    public string CreateWeakEtag(byte[] version)
    {
        ArgumentNullException.ThrowIfNull(version);

        return $"W/\"{Convert.ToBase64String(version)}\"";
    }
}
