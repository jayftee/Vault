using Vault.Core.Models;

namespace Vault.Core.Contracts;

public interface IIdentityContextService
{
    IdentityContext Resolve(RequestContext requestContext);
}
