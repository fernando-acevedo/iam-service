using Iam.Application.Abstractions;
using Iam.Application.Common;
using Iam.Domain.Constants;
using Microsoft.EntityFrameworkCore;

namespace Iam.Application.Users;

/// <summary>
/// Anti-escalada de privilegios: un actor que no es SuperAdmin solo puede otorgar lo que ya tiene
/// (permisos efectivos en todas las apps). El rol SuperAdmin solo lo asigna o quita un SuperAdmin.
/// </summary>
public sealed class PrivilegeGuard(IIamDbContext db, IPermissionResolver resolver)
{
    public const string PrivilegeEscalation = "privilege_escalation";

    private static Error Escalation => Error.Forbidden(PrivilegeEscalation);

    public Task<bool> IsSuperAdminAsync(Guid userId, CancellationToken ct) =>
        (from ur in db.UserRoles
         join r in db.Roles on ur.RoleId equals r.Id
         where ur.UserId == userId && r.Name == SystemRoles.SuperAdmin
         select ur.UserId).AnyAsync(ct);

    /// <summary>Valida el cambio de roles de un usuario (nombres de roles agregados y quitados). Devuelve el error o null.</summary>
    public async Task<Error?> CheckRoleChangeAsync(Guid actorId, IReadOnlyCollection<string> added, IReadOnlyCollection<string> removed, CancellationToken ct)
    {
        if (added.Count == 0 && removed.Count == 0)
        {
            return null;
        }

        if (await IsSuperAdminAsync(actorId, ct))
        {
            return null;
        }

        if (added.Contains(SystemRoles.SuperAdmin) || removed.Contains(SystemRoles.SuperAdmin))
        {
            return Escalation;
        }

        if (added.Count == 0)
        {
            return null;
        }

        var needed = await (from r in db.Roles
                            join rp in db.RolePermissions on r.Id equals rp.RoleId
                            join p in db.Permissions on rp.PermissionId equals p.Id
                            where added.Contains(r.Name!)
                            select p.Code).Distinct().ToListAsync(ct);
        return await ExceedsActorAsync(actorId, needed, ct) ? Escalation : null;
    }

    /// <summary>Valida que los permisos que se AGREGAN a un rol estén contenidos en los del actor.</summary>
    public async Task<Error?> CheckPermissionGrantAsync(Guid actorId, IReadOnlyCollection<Guid> addedPermissionIds, CancellationToken ct)
    {
        if (addedPermissionIds.Count == 0 || await IsSuperAdminAsync(actorId, ct))
        {
            return null;
        }

        var needed = await db.Permissions.AsNoTracking().Where(p => addedPermissionIds.Contains(p.Id)).Select(p => p.Code).ToListAsync(ct);
        return await ExceedsActorAsync(actorId, needed, ct) ? Escalation : null;
    }

    private async Task<bool> ExceedsActorAsync(Guid actorId, IReadOnlyCollection<string> needed, CancellationToken ct)
    {
        if (needed.Count == 0)
        {
            return false;
        }

        var has = await resolver.GetAllPermissionsAsync(actorId, ct);
        return needed.Except(has, StringComparer.Ordinal).Any();
    }
}
