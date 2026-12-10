using Iam.Application.Abstractions;
using Iam.Application.Common;
using Iam.Domain.Constants;
using Iam.Domain.Entities;
using Microsoft.EntityFrameworkCore;

namespace Iam.Application.Applications;

public sealed record ApplicationItem(
    Guid Id,
    string ClientId,
    string Name,
    string Audience,
    bool AllowSelfRegistration,
    Guid? DefaultRoleId,
    bool IsActive,
    int PermissionCount);

public static class ApplicationErrors
{
    public const string NotFound = "application_not_found";
    public const string ClientIdTaken = "client_id_taken";
    public const string AudienceTaken = "audience_taken";
    public const string SystemApplication = "system_application";
}

public sealed class ApplicationReader(IIamDbContext db)
{
    public Task<ApplicationItem?> GetAsync(Guid id, CancellationToken ct) =>
        Query(id).FirstOrDefaultAsync(ct);

    public IQueryable<ApplicationItem> Query(Guid? id = null) =>
        db.ClientApplications.AsNoTracking().Where(a => id == null || a.Id == id).OrderBy(a => a.ClientId).Select(a => new ApplicationItem(
            a.Id,
            a.ClientId,
            a.Name,
            a.Audience,
            a.AllowSelfRegistration,
            a.DefaultRoleId,
            a.IsActive,
            db.Permissions.Count(p => p.ApplicationId == a.Id)));

    /// <summary>Valida el rol por defecto: debe existir y no ser SuperAdmin ni tener permisos iam.*. Devuelve el error o null.</summary>
    public async Task<Error?> CheckDefaultRoleAsync(Guid? roleId, CancellationToken ct)
    {
        if (roleId is not { } id)
        {
            return null;
        }

        var name = await db.Roles.AsNoTracking().Where(r => r.Id == id).Select(r => r.Name).FirstOrDefaultAsync(ct);
        if (name is null)
        {
            return Error.Validation(new Dictionary<string, string[]> { ["defaultRoleId"] = ["role_not_found"] });
        }

        var hasIamPermissions = await db.RolePermissions.AsNoTracking().AnyAsync(
            rp => rp.RoleId == id && rp.Permission!.Application!.ClientId == KnownApplications.Iam, ct);
        return name == SystemRoles.SuperAdmin || hasIamPermissions
            ? Error.Validation(new Dictionary<string, string[]> { ["defaultRoleId"] = ["default_role_not_allowed"] })
            : null;
    }
}

public sealed class ListApplications(ApplicationReader reader)
{
    public async Task<Result<IReadOnlyList<ApplicationItem>>> ExecuteAsync(CancellationToken ct = default)
    {
        var list = await reader.Query().ToListAsync(ct);
        return list;
    }
}

public sealed class GetApplication(ApplicationReader reader)
{
    public async Task<Result<ApplicationItem>> ExecuteAsync(Guid id, CancellationToken ct = default)
    {
        var item = await reader.GetAsync(id, ct);
        return item is null ? Error.NotFound(ApplicationErrors.NotFound) : item;
    }
}

public sealed record CreateApplicationCommand(string ClientId, string Name, string Audience, bool AllowSelfRegistration, Guid? DefaultRoleId);

public sealed class CreateApplication(IIamDbContext db, ApplicationReader reader, TimeProvider time)
{
    public async Task<Result<ApplicationItem>> ExecuteAsync(CreateApplicationCommand command, CancellationToken ct = default)
    {
        if (await db.ClientApplications.AnyAsync(a => a.ClientId == command.ClientId, ct))
        {
            return Error.Conflict(ApplicationErrors.ClientIdTaken);
        }

        if (await db.ClientApplications.AnyAsync(a => a.Audience == command.Audience, ct))
        {
            return Error.Conflict(ApplicationErrors.AudienceTaken);
        }

        if (await reader.CheckDefaultRoleAsync(command.DefaultRoleId, ct) is { } roleError)
        {
            return roleError;
        }

        var app = new ClientApplication(command.ClientId, command.Name, command.Audience, command.AllowSelfRegistration, time.GetUtcNow());
        app.SetDefaultRole(command.DefaultRoleId);
        db.ClientApplications.Add(app);
        await db.SaveChangesAsync(ct);
        return (await reader.GetAsync(app.Id, ct))!;
    }
}

public sealed record UpdateApplicationCommand(Guid Id, string Name, string Audience, bool AllowSelfRegistration, Guid? DefaultRoleId, bool IsActive);

public sealed class UpdateApplication(IIamDbContext db, ApplicationReader reader)
{
    public async Task<Result<ApplicationItem>> ExecuteAsync(UpdateApplicationCommand command, CancellationToken ct = default)
    {
        var app = await db.ClientApplications.FirstOrDefaultAsync(a => a.Id == command.Id, ct);
        if (app is null)
        {
            return Error.NotFound(ApplicationErrors.NotFound);
        }

        if (app.ClientId == KnownApplications.Iam
            && (!command.IsActive || !string.Equals(app.Audience, command.Audience, StringComparison.Ordinal)))
        {
            return Error.Conflict(ApplicationErrors.SystemApplication);
        }

        if (app.ClientId == KnownApplications.Iam && command.AllowSelfRegistration)
        {
            return Error.Conflict(ApplicationErrors.SystemApplication);
        }

        if (await db.ClientApplications.AnyAsync(a => a.Audience == command.Audience && a.Id != app.Id, ct))
        {
            return Error.Conflict(ApplicationErrors.AudienceTaken);
        }

        if (await reader.CheckDefaultRoleAsync(command.DefaultRoleId, ct) is { } roleError)
        {
            return roleError;
        }

        app.Update(command.Name, command.Audience, command.AllowSelfRegistration);
        app.SetDefaultRole(command.DefaultRoleId);
        if (command.IsActive)
        {
            app.Activate();
        }
        else
        {
            app.Deactivate();
        }

        await db.SaveChangesAsync(ct);
        return (await reader.GetAsync(app.Id, ct))!;
    }
}
