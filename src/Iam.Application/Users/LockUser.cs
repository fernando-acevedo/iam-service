using Iam.Application.Common;
using Iam.Domain.Entities;
using Microsoft.AspNetCore.Identity;

namespace Iam.Application.Users;

public sealed class LockUser(UserManager<User> users, UserGuards guards, SessionRevoker revoker, TimeProvider time)
{
    public async Task<Result<bool>> ExecuteAsync(Guid userId, Guid actorId, DateTimeOffset? until, CancellationToken ct = default)
    {
        if (until is { } u && u <= time.GetUtcNow())
        {
            return Error.Validation(new Dictionary<string, string[]> { ["until"] = ["must_be_in_the_future"] });
        }

        return await guards.RunExclusiveAsync<bool>(async () =>
        {
            var user = await users.FindByIdAsync(userId.ToString());
            if (user is null)
            {
                return Error.NotFound(UserGuards.UserNotFound);
            }

            if (await guards.CheckCanDisableAsync(user, actorId, ct) is { } error)
            {
                return error;
            }

            var enabled = await users.SetLockoutEnabledAsync(user, true);
            var set = enabled.Succeeded ? await users.SetLockoutEndDateAsync(user, until ?? DateTimeOffset.MaxValue) : enabled;
            if (!set.Succeeded)
            {
                return UserGuards.FromIdentity(set);
            }

            await revoker.RevokeAsync(user, RefreshTokenRevocationReason.UserDisabled);
            return true;
        }, ct);
    }
}

public sealed class UnlockUser(UserManager<User> users)
{
    public async Task<Result<bool>> ExecuteAsync(Guid userId, CancellationToken ct = default)
    {
        var user = await users.FindByIdAsync(userId.ToString());
        if (user is null)
        {
            return Error.NotFound(UserGuards.UserNotFound);
        }

        var cleared = await users.SetLockoutEndDateAsync(user, null);
        var reset = cleared.Succeeded ? await users.ResetAccessFailedCountAsync(user) : cleared;
        return reset.Succeeded ? true : UserGuards.FromIdentity(reset);
    }
}
