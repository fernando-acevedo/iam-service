using Iam.Application.Abstractions;
using Iam.Application.Common;
using Iam.Application.Users;
using Iam.Domain.Constants;
using Iam.Domain.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace Iam.Application.Roles;

public sealed record RoleSummary(Guid Id, string Name, string? Description, bool IsSystem, int UserCount, int PermissionCount);

public sealed record RolePermissionRef(Guid Id, string Code, string ApplicationClientId);

public sealed record RoleDetail(Guid Id, string Name, string? Description, bool IsSystem, IReadOnlyList<RolePermissionRef> Permissions);

public static class RoleErrors
{
    public const string NotFound = "role_not_found";
    public const string NameTaken = "role_name_taken";
    public const string SystemRole = "system_role";
    public const string InUse = "role_in_use";

    public static Error FromIdentity(IdentityResult result) =>
        result.Errors.Any(e => e.Code is nameof(IdentityErrorDescriber.DuplicateRoleName))
            ? Error.Conflict(NameTaken)
            : Error.Validation(new Dictionary<string, string[]> { ["name"] = [.. result.Errors.Select(e => e.Code)] });
}

public sealed class ListRoles(IIamDbContext db)
{
    public async Task<Result<IReadOnlyList<RoleSummary>>> ExecuteAsync(CancellationToken ct = default)
    {
        var list = await db.Roles.AsNoTracking()
            .OrderBy(r => r.Name)
            .Select(r => new RoleSummary(
                r.Id,
                r.Name!,
                r.Description,
                r.IsSystem,
                db.UserRoles.Count(ur => ur.RoleId == r.Id),
                db.RolePermissions.Count(rp => rp.RoleId == r.Id)))
            .ToListAsync(ct);
        return list;
    }
}

public sealed class GetRole(IIamDbContext db)
{
    public async Task<Result<RoleDetail>> ExecuteAsync(Guid id, CancellationToken ct = default)
    {
        var role = await db.Roles.AsNoTracking().FirstOrDefaultAsync(r => r.Id == id, ct);
        if (role is null)
        {
            return Error.NotFound(RoleErrors.NotFound);
        }

        var permissions = await (from rp in db.RolePermissions
                                 join p in db.Permissions on rp.PermissionId equals p.Id
                                 join a in db.ClientApplications on p.ApplicationId equals a.Id
                                 where rp.RoleId == id
                                 orderby p.Code
                                 select new RolePermissionRef(p.Id, p.Code, a.ClientId)).ToListAsync(ct);
        return new RoleDetail(role.Id, role.Name!, role.Description, role.IsSystem, permissions);
    }
}

public sealed record SaveRoleCommand(string Name, string? Description);

public sealed class CreateRole(RoleManager<Role> roles, TimeProvider time)
{
    public async Task<Result<RoleDetail>> ExecuteAsync(SaveRoleCommand command, CancellationToken ct = default)
    {
        var role = new Role(command.Name.Trim(), command.Description, false, time.GetUtcNow());
        var created = await roles.CreateAsync(role);
        return created.Succeeded
            ? new RoleDetail(role.Id, role.Name!, role.Description, false, [])
            : RoleErrors.FromIdentity(created);
    }
}

public sealed class UpdateRole(RoleManager<Role> roles, GetRole reader)
{
    public async Task<Result<RoleDetail>> ExecuteAsync(Guid id, SaveRoleCommand command, CancellationToken ct = default)
    {
        var role = await roles.FindByIdAsync(id.ToString());
        if (role is null)
        {
            return Error.NotFound(RoleErrors.NotFound);
        }

        var name = command.Name.Trim();
        if (role.IsSystem && !string.Equals(role.Name, name, StringComparison.Ordinal))
        {
            return Error.Conflict(RoleErrors.SystemRole);
        }

        role.Description = command.Description;
        if (!role.IsSystem)
        {
            role.Name = name;
        }

        var updated = await roles.UpdateAsync(role);
        return updated.Succeeded ? await reader.ExecuteAsync(id, ct) : RoleErrors.FromIdentity(updated);
    }
}

public sealed class DeleteRole(RoleManager<Role> roles, IIamDbContext db)
{
    public async Task<Result<bool>> ExecuteAsync(Guid id, CancellationToken ct = default)
    {
        var role = await roles.FindByIdAsync(id.ToString());
        if (role is null)
        {
            return Error.NotFound(RoleErrors.NotFound);
        }

        if (role.IsSystem)
        {
            return Error.Conflict(RoleErrors.SystemRole);
        }

        if (await db.UserRoles.AnyAsync(ur => ur.RoleId == id, ct))
        {
            return Error.Conflict(RoleErrors.InUse);
        }

        var deleted = await roles.DeleteAsync(role);
        return deleted.Succeeded ? true : Error.Validation(new Dictionary<string, string[]> { ["role"] = [.. deleted.Errors.Select(e => e.Code)] });
    }
}

public sealed class SetRolePermissions(IIamDbContext db, PrivilegeGuard privileges, SessionRevoker revoker)
{
    public async Task<Result<bool>> ExecuteAsync(Guid roleId, Guid actorId, IReadOnlyList<Guid> permissionIds, CancellationToken ct = default)
    {
        var role = await db.Roles.AsNoTracking().FirstOrDefaultAsync(r => r.Id == roleId, ct);
        if (role is null)
        {
            return Error.NotFound(RoleErrors.NotFound);
        }

        if (role.Name == SystemRoles.SuperAdmin)
        {
            return Error.Conflict(RoleErrors.SystemRole);
        }

        var ids = permissionIds.Distinct().ToList();
        var existing = await db.Permissions.AsNoTracking().CountAsync(p => ids.Contains(p.Id), ct);
        if (existing != ids.Count)
        {
            return Error.Validation(new Dictionary<string, string[]> { ["permissionIds"] = ["permission_not_found"] });
        }

        var strategy = db.Database.CreateExecutionStrategy();
        var error = await strategy.ExecuteAsync(async () =>
        {
            await using var tx = await db.Database.BeginTransactionAsync(ct);
            var current = await db.RolePermissions.Where(rp => rp.RoleId == roleId).ToListAsync(ct);
            var toAdd = ids.Except(current.Select(rp => rp.PermissionId)).ToList();
            // Solo lo que se AGREGA debe estar contenido en los permisos del actor; quitar siempre se permite.
            if (await privileges.CheckPermissionGrantAsync(actorId, toAdd, ct) is { } escalation)
            {
                await tx.RollbackAsync(ct);
                return escalation;
            }

            db.RolePermissions.RemoveRange(current.Where(rp => !ids.Contains(rp.PermissionId)));
            await db.RolePermissions.AddRangeAsync(toAdd.Select(pid => new RolePermission(roleId, pid)), ct);
            await db.SaveChangesAsync(ct);
            await tx.CommitAsync(ct);
            return null;
        });
        if (error is not null)
        {
            return error;
        }

        // Una sola consulta para los usuarios del rol (sin N+1); el stamp se rota por usuario vía el revoker.
        var affected = await db.Users.Where(u => db.UserRoles.Any(ur => ur.RoleId == roleId && ur.UserId == u.Id)).ToListAsync(ct);
        await revoker.RevokeManyAsync(affected, RefreshTokenRevocationReason.RolesChanged);
        return true;
    }
}
