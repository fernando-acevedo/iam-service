using Iam.Application.Common;
using Iam.Domain.Entities;
using Microsoft.AspNetCore.Identity;

namespace Iam.Application.Auth;

public sealed class GetCurrentUser(UserManager<User> users)
{
    public async Task<Result<CurrentUser>> ExecuteAsync(Guid userId, CancellationToken ct = default)
    {
        var user = await users.FindByIdAsync(userId.ToString());
        if (user is null || !user.IsActive)
        {
            return Error.Unauthorized("invalid_token");
        }

        var roles = (await users.GetRolesAsync(user)).ToArray();
        // Los permisos se resolverán desde la base en la fase 2.
        return new CurrentUser(user.Id, user.Email, $"{user.FirstName} {user.LastName}".Trim(), roles, []);
    }
}
