using System.Net.Http.Json;
using System.Text.Json;
using Iam.Domain.Constants;
using Iam.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Shouldly;

namespace Iam.IntegrationTests;

[Collection("db")]
public class PermissionsDbTests(SqlServerApiFactory factory)
{
    private readonly AuthApi _api = new(factory);

    private static string[] IamCodes => Permissions.Catalog.Where(p => p.ApplicationClientId == "iam").Select(p => p.Code).Order().ToArray();

    private static string[] PermClaim(string token) =>
        new JsonWebToken(token).Claims.Where(c => c.Type == "perm").Select(c => c.Value).Order().ToArray();

    [DbFact]
    public async Task Seed_CreatesCatalogAndAssignments_Idempotently()
    {
        var ct = TestContext.Current.CancellationToken;
        await DatabaseInitializer.InitializeAsync(factory.Services, ct);
        await DatabaseInitializer.InitializeAsync(factory.Services, ct);

        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<IamDbContext>();
        var codes = await db.Permissions.Select(p => p.Code).ToListAsync(ct);
        Permissions.Catalog.Select(p => p.Code).ShouldBeSubsetOf(codes);
        codes.Count.ShouldBe(codes.Distinct().Count());

        async Task<string[]> For(string role) => (await (
            from rp in db.RolePermissions
            join r in db.Roles on rp.RoleId equals r.Id
            join p in db.Permissions on rp.PermissionId equals p.Id
            where r.Name == role
            select p.Code).ToListAsync(ct)).Order().ToArray();

        // Invariante: SuperAdmin tiene todos los iam.* que existan (el catálogo más los creados por API en otros tests).
        var allIamCodes = codes.Where(c => c.StartsWith("iam.", StringComparison.Ordinal)).Order().ToArray();
        IamCodes.ShouldBeSubsetOf(allIamCodes);
        (await For(SystemRoles.SuperAdmin)).ShouldBe(allIamCodes);
        (await For(SystemRoles.InventoryManager)).ShouldBe(
            Permissions.Catalog.Where(p => p.ApplicationClientId == "inventory").Select(p => p.Code).Order().ToArray());
        (await For(SystemRoles.InventoryViewer)).ShouldBe([Permissions.Inventory.ItemsRead, Permissions.Inventory.ReportsRead]);
    }

    [DbFact]
    public async Task Login_Admin_IamToken_HasAllIamPermissionsOnly()
    {
        var token = await _api.GetTokenAsync(SqlServerApiFactory.AdminEmail, SqlServerApiFactory.AdminPassword, "iam");

        var perms = PermClaim(token);
        IamCodes.ShouldBeSubsetOf(perms);
        perms.ShouldAllBe(p => p.StartsWith("iam."));
    }

    [DbFact]
    public async Task Login_InventoryViewer_PermissionsDependOnApplication()
    {
        var user = await _api.CreateUserAsync(roles: SystemRoles.InventoryViewer);

        var inv = await _api.GetTokenAsync(user.Email!, AuthApi.StrongPassword, "inventory");
        PermClaim(inv).ShouldBe([Permissions.Inventory.ItemsRead, Permissions.Inventory.ReportsRead]);

        var iam = await _api.GetTokenAsync(user.Email!, AuthApi.StrongPassword, "iam");
        PermClaim(iam).ShouldBeEmpty();
    }

    [DbFact]
    public async Task Me_ReflectsPermissionsOfTokenAudience()
    {
        var token = await _api.GetTokenAsync(SqlServerApiFactory.AdminEmail, SqlServerApiFactory.AdminPassword, "iam");

        var response = await _api.AuthenticatedClient(token).GetAsync("/api/v1/auth/me", TestContext.Current.CancellationToken);

        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.Current.CancellationToken);
        var permissions = body.GetProperty("permissions").EnumerateArray().Select(p => p.GetString()!).ToArray();
        IamCodes.ShouldBeSubsetOf(permissions);
        permissions.ShouldAllBe(p => p.StartsWith("iam."));
    }
}
