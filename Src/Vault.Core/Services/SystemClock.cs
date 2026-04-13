using Vault.Core.Contracts;

namespace Vault.Core.Services;

public sealed class SystemClock : IClock
{
    public DateTime UtcNow => DateTime.UtcNow;
}
