using Iam.Application.Abstractions;
using Iam.Application.Common;
using Iam.Domain.Constants;
using Iam.Domain.Entities;
using Microsoft.EntityFrameworkCore;

namespace Iam.Application.Permissions;

public sealed record PermissionItem(Guid Id, string Code, string? Description, string? Group, Guid ApplicationId, string ApplicationClientId);

public static class PermissionErrors
{
    public const string NotFound = "permission_not_found";
    public const string CodeTaken = "permission_code_taken";
    public const string InUse = "permission_in_use";
    public const string SystemPermission = "system_permission";
    public const string ApplicationNotFound = "application_not_found";
}

public sealed class ListPermissions(IIamDbContext db)
{
    public async Task<Result<IReadOnlyList<PermissionItem>>> ExecuteAsync(Guid? applicationId, CancellationToken ct = default)
    {
        var query = db.Permissions.AsNoTracking().AsQueryable();
        if (applicationId is { } appId)
        {
            query = query.Where(p => p.ApplicationId == appId);
        }

        var list = await query.OrderBy(p => p.Code)
            .Select(p => new PermissionItem(p.Id, p.Code, p.Description, p.Group, p.ApplicationId, p.Application!.ClientId))
            .ToListAsync(ct);
        return list;
    }
}

public sealed class GetPermission(IIamDbContext db)
{
    public async Task<Result<PermissionItem>> ExecuteAsync(Guid id, CancellationToken ct = default)
    {
        var item = await db.Permissions.AsNoTracking().Where(p => p.Id == id)
            .Select(p => new PermissionItem(p.Id, p.Code, p.Description, p.Group, p.ApplicationId, p.Application!.ClientId))
            .FirstOrDefaultAsync(ct);
        return item is null ? Error.NotFound(PermissionErrors.NotFound) : item;
    }
}

public sealed record CreatePermissionCommand(Guid ApplicationId, string Code, string? Description, string? Group);

public sealed class CreatePermission(IIamDbContext db, TimeProvider time)
{
    public async Task<Result<PermissionItem>> ExecuteAsync(CreatePermissionCommand command, CancellationToken ct = default)
    {
        var app = await db.ClientApplications.AsNoTracking().FirstOrDefaultAsync(a => a.Id == command.ApplicationId, ct);
        if (app is null)
        {
            return Error.Validation(new Dictionary<string, string[]> { ["applicationId"] = [PermissionErrors.ApplicationNotFound] });
        }

        var created = Permission.Create(app, command.Code, command.Description, command.Group, time.GetUtcNow());
        if (!created.IsSuccess)
        {
            return Error.Validation(new Dictionary<string, string[]> { ["code"] = [created.Error!] });
        }

        var permission = created.Value;
        if (await db.Permissions.AnyAsync(p => p.Code == permission.Code, ct))
        {
            return Error.Conflict(PermissionErrors.CodeTaken);
        }

        db.Permissions.Add(permission);
        if (app.ClientId == KnownApplications.Iam)
        {
            // Los permisos de la app iam se otorgan a SuperAdmin en la misma transacción (un único SaveChanges).
            var superAdminId = await db.Roles.AsNoTracking().Where(r => r.Name == SystemRoles.SuperAdmin).Select(r => r.Id).FirstOrDefaultAsync(ct);
            if (superAdminId != Guid.Empty)
            {
                db.RolePermissions.Add(new RolePermission(superAdminId, permission.Id));
            }
        }

        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException)
        {
            return Error.Conflict(PermissionErrors.CodeTaken);
        }

        return new PermissionItem(permission.Id, permission.Code, permission.Description, permission.Group, app.Id, app.ClientId);
    }
}

public sealed class DeletePermission(IIamDbContext db)
{
    public async Task<Result<bool>> ExecuteAsync(Guid id, CancellationToken ct = default)
    {
        var permission = await db.Permissions.FirstOrDefaultAsync(p => p.Id == id, ct);
        if (permission is null)
        {
            return Error.NotFound(PermissionErrors.NotFound);
        }

        if (Domain.Constants.Permissions.Catalog.Any(c => c.ApplicationClientId == KnownApplications.Iam && c.Code == permission.Code))
        {
            return Error.Conflict(PermissionErrors.SystemPermission);
        }

        if (await db.RolePermissions.AnyAsync(rp => rp.PermissionId == id, ct))
        {
            return Error.Conflict(PermissionErrors.InUse);
        }

        db.Permissions.Remove(permission);
        await db.SaveChangesAsync(ct);
        return true;
    }
}
