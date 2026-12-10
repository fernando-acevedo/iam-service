using Iam.Domain.Constants;
using Iam.Domain.Entities;
using Iam.Infrastructure.Persistence;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Iam.IntegrationTests;

[Collection("db")]
public class SeedTests(SqlServerApiFactory factory)
{
    [DbFact]
    public async Task Seed_CreatesAppsRolesAndAdmin()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<IamDbContext>();

        var apps = await db.ClientApplications.ToListAsync(TestContext.Current.CancellationToken);
        apps.Single(a => a.ClientId == KnownApplications.Iam).Audience.ShouldBe(KnownApplications.IamAudience);
        apps.Single(a => a.ClientId == KnownApplications.Inventory).Audience.ShouldBe("inventory-api");

        var roles = await db.Roles.Where(r => r.IsSystem).Select(r => r.Name!).ToListAsync(TestContext.Current.CancellationToken);
        roles.ShouldBeSubsetOf(SystemRoles.All);
        roles.Count.ShouldBe(SystemRoles.All.Count);

        var users = scope.ServiceProvider.GetRequiredService<UserManager<User>>();
        var admin = await users.FindByEmailAsync(SqlServerApiFactory.AdminEmail);
        admin.ShouldNotBeNull();
        (await users.IsInRoleAsync(admin, SystemRoles.SuperAdmin)).ShouldBeTrue();
    }

    [DbFact]
    public async Task Seed_IsIdempotent()
    {
        await DatabaseInitializer.InitializeAsync(factory.Services, TestContext.Current.CancellationToken);
        await DatabaseInitializer.InitializeAsync(factory.Services, TestContext.Current.CancellationToken);

        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<IamDbContext>();
        var ct = TestContext.Current.CancellationToken;
        (await db.ClientApplications.CountAsync(a => a.ClientId == "iam" || a.ClientId == "inventory", ct)).ShouldBe(2);
        (await db.Roles.CountAsync(r => r.IsSystem, ct)).ShouldBe(SystemRoles.All.Count);
        (await db.Users.CountAsync(u => u.Email == SqlServerApiFactory.AdminEmail, ct)).ShouldBe(1);
    }
}
