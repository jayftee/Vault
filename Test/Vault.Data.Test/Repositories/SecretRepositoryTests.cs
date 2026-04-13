using Vault.Data.Repositories;
using Vault.Data.Test.TestHelpers;

namespace Vault.Data.Test.Repositories;

public class SecretRepositoryTests
{
    [Fact]
    public void Constructor_Allows_Null_LoggerFactory()
    {
        var cf = new FakeDbSession();
        var repo = new SecretRepository(cf, null);
        Assert.NotNull(repo);
    }
}
