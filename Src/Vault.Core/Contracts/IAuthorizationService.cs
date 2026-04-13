using Vault.Core.Models;

namespace Vault.Core.Contracts;

public interface IAuthorizationService
{
    bool CanReadSecret(RequestContext requestContext, string contributorSid, string? readerSid);

    bool CanManageSecret(RequestContext requestContext, string contributorSid);
}
