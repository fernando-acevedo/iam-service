using Iam.Application.Abstractions;
using Iam.Application.Common;
using Iam.Domain.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace Iam.Application.Auth;

public sealed class GetCurrentUser(UserManager<User> users, IIamDbContext db, IPermissionResolver permissionResolver)
{
    public async Task<Result<CurrentUser>> ExecuteAsync(Guid userId, string? audience, CancellationToken ct = default)
    {
        var user = await users.FindByIdAsync(userId.ToString());
        if (user is null || !user.IsActive)
        {
            return Error.Unauthorized("invalid_token");
        }

        var roles = (await users.GetRolesAsync(user)).ToArray();
        var appId = string.IsNullOrEmpty(audience)
            ? (Guid?)null
            : await db.ClientApplications.AsNoTracking().Where(a => a.Audience == audience && a.IsActive).Select(a => (Guid?)a.Id).FirstOrDefaultAsync(ct);
        IReadOnlyList<string> permissions = appId is { } id ? await permissionResolver.GetPermissionsAsync(user.Id, id, ct) : [];
        return new CurrentUser(user.Id, user.Email, $"{user.FirstName} {user.LastName}".Trim(), roles, permissions);
    }
}
