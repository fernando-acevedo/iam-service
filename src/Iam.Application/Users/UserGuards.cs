using Iam.Application.Abstractions;
using Iam.Application.Common;
using Iam.Domain.Constants;
using Iam.Domain.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;

namespace Iam.Application.Users;

/// <summary>Reglas de negocio compartidas de administración de usuarios.</summary>
public sealed class UserGuards(IIamDbContext db)
{
    public const string LastSuperAdmin = "last_superadmin";
    public const string CannotModifySelf = "cannot_modify_self";
    public const string UserNotFound = "user_not_found";

    /// <summary>Verdadero si el usuario es SuperAdmin activo y no existe otro SuperAdmin activo.</summary>
    public async Task<bool> IsLastActiveSuperAdminAsync(User user, CancellationToken ct)
    {
        if (!user.IsActive)
        {
            return false;
        }

        var superAdmins = SuperAdminIds();
        if (!await superAdmins.AnyAsync(id => id == user.Id, ct))
        {
            return false;
        }

        return !await superAdmins.AnyAsync(id => id != user.Id, ct);
    }

    /// <summary>
    /// Ejecuta <paramref name="work"/> en una transacción (dentro de la execution strategy) tras tomar el lock de aplicación
    /// exclusivo de SuperAdmins, de modo que "contar SuperAdmins activos + modificar" sea atómico entre requests concurrentes.
    /// Confirma si el resultado es exitoso; si no, revierte.
    /// </summary>
    public async Task<Result<T>> RunExclusiveAsync<T>(Func<Task<Result<T>>> work, CancellationToken ct)
    {
        var strategy = db.Database.CreateExecutionStrategy();
        return await strategy.ExecuteAsync(async () =>
        {
            await using var tx = await db.Database.BeginTransactionAsync(ct);
            await db.Database.ExecuteSqlRawAsync(
                "DECLARE @r int; EXEC @r = sp_getapplock @Resource = 'iam:superadmins', @LockMode = 'Exclusive', @LockOwner = 'Transaction', @LockTimeout = 15000; "
                + "IF @r < 0 THROW 50001, 'Could not acquire superadmins lock', 1;",
                ct);
            var result = await work();
            if (result.IsSuccess)
            {
                await tx.CommitAsync(ct);
            }
            else
            {
                await tx.RollbackAsync(ct);
            }

            return result;
        });
    }

    private IQueryable<Guid> SuperAdminIds() =>
        from ur in db.UserRoles
        join r in db.Roles on ur.RoleId equals r.Id
        join u in db.Users on ur.UserId equals u.Id
        where r.Name == SystemRoles.SuperAdmin && u.IsActive
        select u.Id;

    /// <summary>Valida las reglas para desactivar/borrar/bloquear. Devuelve el error o null.</summary>
    public async Task<Error?> CheckCanDisableAsync(User user, Guid actorId, CancellationToken ct)
    {
        if (user.Id == actorId)
        {
            return Error.Conflict(CannotModifySelf);
        }

        return await IsLastActiveSuperAdminAsync(user, ct) ? Error.Conflict(LastSuperAdmin) : null;
    }

    public static Error FromIdentity(IdentityResult result)
    {
        if (result.Errors.Any(e => e.Code is nameof(IdentityErrorDescriber.DuplicateEmail) or nameof(IdentityErrorDescriber.DuplicateUserName)))
        {
            return Error.Conflict("email_already_registered");
        }

        var details = result.Errors
            .GroupBy(e => e.Code.StartsWith("Password", StringComparison.Ordinal) ? "password"
                : e.Code.Contains("Email", StringComparison.Ordinal) ? "email"
                : "user")
            .ToDictionary(g => g.Key, g => g.Select(e => e.Code).ToArray());
        return Error.Validation(details);
    }
}

/// <summary>Punto único de invalidación de sesiones de un usuario.</summary>
public sealed class SessionRevoker(UserManager<User> users, IMemoryCache cache)
{
    public async Task RevokeAsync(User user)
    {
        await users.UpdateSecurityStampAsync(user);
        // Fase 3: revocar refresh tokens del usuario
        cache.Remove(SessionCacheKeys.For(user.Id));
    }

    public async Task RevokeManyAsync(IEnumerable<User> targets)
    {
        foreach (var user in targets)
        {
            await RevokeAsync(user);
        }
    }
}

/// <summary>Clave de la caché de validez de sesión (usuario existe, activo y no bloqueado) usada por la API del IAM.</summary>
public static class SessionCacheKeys
{
    public static string For(Guid userId) => $"iam:session:{userId:N}";
}

public sealed class UserReader(IIamDbContext db, TimeProvider time)
{
    public async Task<UserDetail?> GetDetailAsync(Guid id, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var u = await db.Users.AsNoTracking().Where(x => x.Id == id)
            .Select(x => new
            {
                x.Id,
                x.Email,
                x.FirstName,
                x.LastName,
                x.IsActive,
                Locked = x.LockoutEnd != null && x.LockoutEnd > now,
                x.CreatedAt,
                x.LastLoginAt,
            })
            .FirstOrDefaultAsync(ct);
        if (u is null)
        {
            return null;
        }

        var roles = await (from ur in db.UserRoles
                           join r in db.Roles on ur.RoleId equals r.Id
                           where ur.UserId == id
                           orderby r.Name
                           select new RoleRef(r.Id, r.Name!)).ToListAsync(ct);
        return new UserDetail(u.Id, u.Email ?? string.Empty, u.FirstName, u.LastName, u.IsActive, u.Locked, roles, u.CreatedAt, u.LastLoginAt);
    }
}
