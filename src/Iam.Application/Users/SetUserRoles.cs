using Iam.Application.Abstractions;
using Iam.Application.Common;
using Iam.Domain.Constants;
using Iam.Domain.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace Iam.Application.Users;

public sealed class SetUserRoles(UserManager<User> users, IIamDbContext db, UserGuards guards, PrivilegeGuard privileges, SessionRevoker revoker)
{
    public async Task<Result<bool>> ExecuteAsync(Guid userId, Guid actorId, IReadOnlyList<Guid> roleIds, CancellationToken ct = default)
    {
        if (userId == actorId)
        {
            return Error.Conflict(UserGuards.CannotModifySelf);
        }

        return await guards.RunExclusiveAsync<bool>(async () =>
        {
            var user = await users.FindByIdAsync(userId.ToString());
            if (user is null)
            {
                return Error.NotFound(UserGuards.UserNotFound);
            }

            var ids = roleIds.Distinct().ToList();
            var target = await db.Roles.AsNoTracking().Where(r => ids.Contains(r.Id)).Select(r => r.Name!).ToListAsync(ct);
            if (target.Count != ids.Count)
            {
                return Error.Validation(new Dictionary<string, string[]> { ["roleIds"] = ["role_not_found"] });
            }

            var current = (await users.GetRolesAsync(user)).ToList();
            if (current.Contains(SystemRoles.SuperAdmin) && !target.Contains(SystemRoles.SuperAdmin)
                && await guards.IsLastActiveSuperAdminAsync(user, ct))
            {
                return Error.Conflict(UserGuards.LastSuperAdmin);
            }

            var toAdd = target.Except(current).ToList();
            var toRemove = current.Except(target).ToList();
            if (await privileges.CheckRoleChangeAsync(actorId, toAdd, toRemove, ct) is { } escalation)
            {
                return escalation;
            }

            if (toAdd.Count == 0 && toRemove.Count == 0)
            {
                return true;
            }

            var removed = toRemove.Count == 0 ? IdentityResult.Success : await users.RemoveFromRolesAsync(user, toRemove);
            var added = !removed.Succeeded || toAdd.Count == 0 ? IdentityResult.Success : await users.AddToRolesAsync(user, toAdd);
            if (!removed.Succeeded || !added.Succeeded)
            {
                var errors = (removed.Succeeded ? added : removed).Errors.Select(e => e.Code).ToArray();
                return Error.Validation(new Dictionary<string, string[]> { ["roleIds"] = errors });
            }

            await revoker.RevokeAsync(user, RefreshTokenRevocationReason.RolesChanged);
            return true;
        }, ct);
    }
}
