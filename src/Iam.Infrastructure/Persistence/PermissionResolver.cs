using Iam.Application.Abstractions;
using Microsoft.EntityFrameworkCore;

namespace Iam.Infrastructure.Persistence;

public sealed class PermissionResolver(IamDbContext db) : IPermissionResolver
{
    public async Task<IReadOnlyList<string>> GetPermissionsAsync(Guid userId, Guid applicationId, CancellationToken ct = default) =>
        await (from ur in db.UserRoles.AsNoTracking()
               join rp in db.RolePermissions.AsNoTracking() on ur.RoleId equals rp.RoleId
               join p in db.Permissions.AsNoTracking() on rp.PermissionId equals p.Id
               where ur.UserId == userId && p.ApplicationId == applicationId
               select p.Code)
            .Distinct()
            .OrderBy(c => c)
            .ToListAsync(ct);

    public async Task<IReadOnlyList<string>> GetAllPermissionsAsync(Guid userId, CancellationToken ct = default) =>
        await (from ur in db.UserRoles.AsNoTracking()
               join rp in db.RolePermissions.AsNoTracking() on ur.RoleId equals rp.RoleId
               join p in db.Permissions.AsNoTracking() on rp.PermissionId equals p.Id
               where ur.UserId == userId
               select p.Code)
            .Distinct()
            .OrderBy(c => c)
            .ToListAsync(ct);
}
