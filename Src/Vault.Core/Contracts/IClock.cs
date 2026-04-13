namespace Vault.Core.Contracts;

public interface IClock
{
    DateTime UtcNow { get; }
}
