using Iam.Application.Common;
using Iam.Domain.Entities;
using Microsoft.AspNetCore.Identity;

namespace Iam.Application.Users;

/// <summary>Baja lógica (idempotente).</summary>
public sealed class DeactivateUser(UserManager<User> users, UserGuards guards, SessionRevoker revoker)
{
    public Task<Result<bool>> ExecuteAsync(Guid userId, Guid actorId, CancellationToken ct = default) =>
        guards.RunExclusiveAsync<bool>(async () =>
        {
            var user = await users.FindByIdAsync(userId.ToString());
            if (user is null)
            {
                return Error.NotFound(UserGuards.UserNotFound);
            }

            if (!user.IsActive)
            {
                return true;
            }

            if (await guards.CheckCanDisableAsync(user, actorId, ct) is { } error)
            {
                return error;
            }

            user.IsActive = false;
            var updated = await users.UpdateAsync(user);
            if (!updated.Succeeded)
            {
                return UserGuards.FromIdentity(updated);
            }

            await revoker.RevokeAsync(user, RefreshTokenRevocationReason.UserDisabled);
            return true;
        }, ct);
}
