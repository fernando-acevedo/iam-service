using Iam.Application.Common;
using Iam.Domain.Entities;
using Microsoft.AspNetCore.Identity;

namespace Iam.Application.Users;

public sealed class UpdateUser(UserManager<User> users, UserGuards guards, SessionRevoker revoker, UserReader reader)
{
    public async Task<Result<UserDetail>> ExecuteAsync(UpdateUserCommand c, CancellationToken ct = default)
    {
        var result = await guards.RunExclusiveAsync<bool>(async () =>
        {
            var user = await users.FindByIdAsync(c.UserId.ToString());
            if (user is null)
            {
                return Error.NotFound(UserGuards.UserNotFound);
            }

            var deactivating = user.IsActive && !c.IsActive;
            if (deactivating && await guards.CheckCanDisableAsync(user, c.ActorId, ct) is { } error)
            {
                return error;
            }

            user.FirstName = c.FirstName;
            user.LastName = c.LastName;
            user.IsActive = c.IsActive;
            var updated = await users.UpdateAsync(user);
            if (!updated.Succeeded)
            {
                return UserGuards.FromIdentity(updated);
            }

            if (deactivating)
            {
                await revoker.RevokeAsync(user, RefreshTokenRevocationReason.UserDisabled);
            }

            return true;
        }, ct);

        return result.IsSuccess ? (await reader.GetDetailAsync(c.UserId, ct))! : result.Error;
    }
}
