using Iam.Domain.Constants;
using Iam.Domain.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Iam.Infrastructure.Persistence;

/// <summary>Aplica migraciones y un seed idempotente. Se invoca al arrancar si Database:MigrateOnStartup es true.</summary>
public static class DatabaseInitializer
{
    public static async Task InitializeAsync(IServiceProvider services, CancellationToken ct = default)
    {
        await using var scope = services.CreateAsyncScope();
        var sp = scope.ServiceProvider;
        var logger = sp.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(DatabaseInitializer));
        var db = sp.GetRequiredService<IamDbContext>();

        logger.LogInformation("Applying database migrations...");
        await db.Database.MigrateAsync(ct);

        var time = sp.GetRequiredService<TimeProvider>();
        await SeedApplicationsAsync(db, time, ct);
        await SeedRolesAsync(sp.GetRequiredService<RoleManager<Role>>(), time, logger);
        await SeedPermissionsAsync(db, time, ct);
        await SeedAdminAsync(sp.GetRequiredService<UserManager<User>>(), sp.GetRequiredService<IConfiguration>(), time, logger);
    }

    private static async Task SeedApplicationsAsync(IamDbContext db, TimeProvider time, CancellationToken ct)
    {
        (string ClientId, string Name, string Audience)[] apps =
        [
            (KnownApplications.Iam, "IAM Service", KnownApplications.IamAudience),
            (KnownApplications.Inventory, "Inventory", "inventory-api"),
        ];

        foreach (var (clientId, name, audience) in apps)
        {
            if (!await db.ClientApplications.AnyAsync(a => a.ClientId == clientId, ct))
            {
                db.ClientApplications.Add(new ClientApplication(clientId, name, audience, allowSelfRegistration: false, time.GetUtcNow()));
            }
        }

        await db.SaveChangesAsync(ct);
    }

    private static async Task SeedRolesAsync(RoleManager<Role> roles, TimeProvider time, ILogger logger)
    {
        foreach (var name in SystemRoles.All)
        {
            if (await roles.RoleExistsAsync(name))
            {
                continue;
            }

            var result = await roles.CreateAsync(new Role(name, null, isSystem: true, time.GetUtcNow()));
            if (!result.Succeeded)
            {
                throw new InvalidOperationException($"Could not seed role '{name}': {Describe(result)}");
            }
        }

        logger.LogInformation("System roles seeded.");
    }

    private static async Task SeedPermissionsAsync(IamDbContext db, TimeProvider time, CancellationToken ct)
    {
        var apps = await db.ClientApplications.ToDictionaryAsync(a => a.ClientId, ct);
        var existing = await db.Permissions.Select(p => p.Code).ToListAsync(ct);
        var known = existing.ToHashSet(StringComparer.Ordinal);

        foreach (var def in Permissions.Catalog.Where(d => !known.Contains(d.Code)))
        {
            var created = Permission.Create(apps[def.ApplicationClientId], def.Code, def.Description, def.Group, time.GetUtcNow());
            if (!created.IsSuccess)
            {
                throw new InvalidOperationException($"Invalid catalog permission '{def.Code}': {created.Error}");
            }

            db.Permissions.Add(created.Value);
        }

        await db.SaveChangesAsync(ct);

        var permissionIds = await db.Permissions.ToDictionaryAsync(p => p.Code, p => p.Id, ct);
        var roleIds = await db.Roles.Where(r => r.IsSystem).ToDictionaryAsync(r => r.Name!, r => r.Id, ct);
        var assigned = (await db.RolePermissions.Select(rp => new { rp.RoleId, rp.PermissionId }).ToListAsync(ct))
            .Select(x => (x.RoleId, x.PermissionId))
            .ToHashSet();

        foreach (var roleName in SystemRoles.All)
        {
            if (!roleIds.TryGetValue(roleName, out var roleId))
            {
                continue;
            }

            foreach (var code in Permissions.ForRole(roleName))
            {
                if (assigned.Add((roleId, permissionIds[code])))
                {
                    db.RolePermissions.Add(new RolePermission(roleId, permissionIds[code]));
                }
            }
        }

        await db.SaveChangesAsync(ct);
    }

    private static async Task SeedAdminAsync(UserManager<User> users, IConfiguration config, TimeProvider time, ILogger logger)
    {
        var email = config["Seed:AdminEmail"];
        var password = config["Seed:AdminPassword"];
        if (string.IsNullOrWhiteSpace(email))
        {
            logger.LogWarning("Seed:AdminEmail is not configured; admin user not created.");
            return;
        }

        var admin = await users.FindByEmailAsync(email);
        if (admin is null)
        {
            if (string.IsNullOrWhiteSpace(password))
            {
                logger.LogWarning("Seed:AdminPassword is not configured; admin user not created.");
                return;
            }

            admin = new User
            {
                Id = Guid.NewGuid(),
                UserName = email,
                Email = email,
                EmailConfirmed = true,
                FirstName = "System",
                LastName = "Admin",
                IsActive = true,
                CreatedAt = time.GetUtcNow(),
            };
            var created = await users.CreateAsync(admin, password);
            if (!created.Succeeded)
            {
                throw new InvalidOperationException($"Could not seed admin user: {Describe(created)}");
            }
        }

        if (!await users.IsInRoleAsync(admin, SystemRoles.SuperAdmin))
        {
            var added = await users.AddToRoleAsync(admin, SystemRoles.SuperAdmin);
            if (!added.Succeeded)
            {
                throw new InvalidOperationException($"Could not assign SuperAdmin role: {Describe(added)}");
            }
        }
    }

    private static string Describe(IdentityResult result) => string.Join("; ", result.Errors.Select(e => e.Code));
}
