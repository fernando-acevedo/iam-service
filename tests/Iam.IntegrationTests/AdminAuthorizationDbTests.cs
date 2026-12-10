using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Iam.Domain.Constants;
using Iam.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Iam.IntegrationTests;

/// <summary>Cobertura 403 de todos los endpoints admin y reglas anti-escalada de privilegios.</summary>
[Collection("db")]
public class AdminAuthorizationDbTests(SqlServerApiFactory factory)
{
    private readonly AuthApi _api = new(factory);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public static TheoryData<string, string> AdminEndpoints => new()
    {
        { "GET", "/api/v1/users" },
        { "GET", "/api/v1/users/{id}" },
        { "POST", "/api/v1/users" },
        { "PUT", "/api/v1/users/{id}" },
        { "DELETE", "/api/v1/users/{id}" },
        { "PUT", "/api/v1/users/{id}/roles" },
        { "POST", "/api/v1/users/{id}/lock" },
        { "POST", "/api/v1/users/{id}/unlock" },
        { "GET", "/api/v1/roles" },
        { "GET", "/api/v1/roles/{id}" },
        { "POST", "/api/v1/roles" },
        { "PUT", "/api/v1/roles/{id}" },
        { "DELETE", "/api/v1/roles/{id}" },
        { "PUT", "/api/v1/roles/{id}/permissions" },
        { "GET", "/api/v1/permissions" },
        { "GET", "/api/v1/permissions/{id}" },
        { "POST", "/api/v1/permissions" },
        { "DELETE", "/api/v1/permissions/{id}" },
        { "GET", "/api/v1/applications" },
        { "GET", "/api/v1/applications/{id}" },
        { "POST", "/api/v1/applications" },
        { "PUT", "/api/v1/applications/{id}" },
    };

    private async Task<HttpClient> AdminClientAsync() =>
        _api.AuthenticatedClient(await _api.GetTokenAsync(SqlServerApiFactory.AdminEmail, SqlServerApiFactory.AdminPassword, "iam"));

    private static async Task<JsonElement> Json(HttpResponseMessage r) => await r.Content.ReadFromJsonAsync<JsonElement>(Ct);

    private static async Task<string?> Code(HttpResponseMessage r) => (await Json(r)).GetProperty("code").GetString();

    private async Task<Guid> RoleIdAsync(string name)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<IamDbContext>().Roles.Where(r => r.Name == name).Select(r => r.Id).SingleAsync(Ct);
    }

    private async Task<Guid> PermissionIdAsync(string code)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<IamDbContext>().Permissions.Where(p => p.Code == code).Select(p => p.Id).SingleAsync(Ct);
    }

    private static async Task<Guid> CreateRoleAsync(HttpClient client)
    {
        var r = await client.PostAsJsonAsync("/api/v1/roles", new { name = "role-" + Guid.NewGuid().ToString("N")[..12], description = "d" }, Ct);
        r.StatusCode.ShouldBe(HttpStatusCode.Created);
        return (await Json(r)).GetProperty("id").GetGuid();
    }

    [DbTheory]
    [MemberData(nameof(AdminEndpoints))]
    public async Task AdminEndpoint_WithoutRequiredPermission_Returns403(string method, string route)
    {
        var user = await _api.CreateUserAsync(roles: SystemRoles.InventoryViewer);
        var client = _api.AuthenticatedClient(await _api.GetTokenAsync(user.Email!, AuthApi.StrongPassword, "iam"));
        var request = new HttpRequestMessage(new HttpMethod(method), route.Replace("{id}", Guid.NewGuid().ToString()));
        if (method is "POST" or "PUT")
        {
            request.Content = JsonContent.Create(new { });
        }

        var response = await client.SendAsync(request, Ct);

        response.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await Code(response)).ShouldBe("forbidden");
    }

    [DbFact]
    public async Task NonSuperAdmin_CannotAssignSuperAdmin_ToUser_Returns403PrivilegeEscalation()
    {
        var (_, actor) = await _api.CreateActorAsync(Permissions.Iam.UsersManage, Permissions.Iam.RolesManage);
        var superAdmin = await RoleIdAsync(SystemRoles.SuperAdmin);
        var target = await _api.CreateUserAsync();

        var set = await actor.PutAsJsonAsync($"/api/v1/users/{target.Id}/roles", new { roleIds = new[] { superAdmin } }, Ct);
        set.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await Code(set)).ShouldBe("privilege_escalation");

        var create = await actor.PostAsJsonAsync("/api/v1/users",
            new { email = AuthApi.UniqueEmail(), firstName = "N", lastName = "U", password = AuthApi.StrongPassword, roleIds = new[] { superAdmin } }, Ct);
        create.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await Code(create)).ShouldBe("privilege_escalation");
    }

    [DbFact]
    public async Task NonSuperAdmin_CannotRemoveSuperAdmin_FromAnotherSuperAdmin()
    {
        var (_, actor) = await _api.CreateActorAsync(Permissions.Iam.UsersManage);
        var other = await _api.CreateUserAsync(roles: SystemRoles.SuperAdmin);

        var response = await actor.PutAsJsonAsync($"/api/v1/users/{other.Id}/roles", new { roleIds = Array.Empty<Guid>() }, Ct);

        response.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await Code(response)).ShouldBe("privilege_escalation");
    }

    [DbFact]
    public async Task NonSuperAdmin_CanOnlyAssignRoles_WhosePermissionsItAlreadyHas()
    {
        var (_, actor) = await _api.CreateActorAsync(Permissions.Iam.UsersManage, Permissions.Iam.RolesManage);
        var target = await _api.CreateUserAsync();
        var viewer = await RoleIdAsync(SystemRoles.InventoryViewer);

        var denied = await actor.PutAsJsonAsync($"/api/v1/users/{target.Id}/roles", new { roleIds = new[] { viewer } }, Ct);
        denied.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await Code(denied)).ShouldBe("privilege_escalation");

        var ownRole = await CreateRoleAsync(actor);
        (await actor.PutAsJsonAsync($"/api/v1/roles/{ownRole}/permissions", new { permissionIds = new[] { await PermissionIdAsync(Permissions.Iam.UsersManage) } }, Ct))
            .StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await actor.PutAsJsonAsync($"/api/v1/users/{target.Id}/roles", new { roleIds = new[] { ownRole } }, Ct))
            .StatusCode.ShouldBe(HttpStatusCode.NoContent);
    }

    [DbFact]
    public async Task NonSuperAdmin_CannotGrantPermissionsItLacks_ButCanRemove()
    {
        var (_, actor) = await _api.CreateActorAsync(Permissions.Iam.UsersManage, Permissions.Iam.RolesManage);
        var role = await CreateRoleAsync(actor);
        var itemsRead = await PermissionIdAsync(Permissions.Inventory.ItemsRead);

        var denied = await actor.PutAsJsonAsync($"/api/v1/roles/{role}/permissions", new { permissionIds = new[] { itemsRead } }, Ct);
        denied.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await Code(denied)).ShouldBe("privilege_escalation");

        var iamPerm = await actor.PutAsJsonAsync($"/api/v1/roles/{role}/permissions", new { permissionIds = new[] { await PermissionIdAsync(Permissions.Iam.AuditRead) } }, Ct);
        iamPerm.StatusCode.ShouldBe(HttpStatusCode.Forbidden);

        // Rol con un permiso que el actor no tiene (lo otorga el SuperAdmin): el actor puede quitarlo.
        var admin = await AdminClientAsync();
        var held = await CreateRoleAsync(admin);
        (await admin.PutAsJsonAsync($"/api/v1/roles/{held}/permissions", new { permissionIds = new[] { itemsRead } }, Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await actor.PutAsJsonAsync($"/api/v1/roles/{held}/permissions", new { permissionIds = Array.Empty<Guid>() }, Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
    }

    [DbFact]
    public async Task SuperAdmin_CanAssignSuperAdmin_AndGrantAnyPermission()
    {
        var admin = await AdminClientAsync();
        var target = await _api.CreateUserAsync();
        var superAdmin = await RoleIdAsync(SystemRoles.SuperAdmin);
        (await admin.PutAsJsonAsync($"/api/v1/users/{target.Id}/roles", new { roleIds = new[] { superAdmin } }, Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await admin.PutAsJsonAsync($"/api/v1/users/{target.Id}/roles", new { roleIds = Array.Empty<Guid>() }, Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        var role = await CreateRoleAsync(admin);
        var ids = new[] { await PermissionIdAsync(Permissions.Inventory.ItemsRead), await PermissionIdAsync(Permissions.Iam.AuditRead) };
        (await admin.PutAsJsonAsync($"/api/v1/roles/{role}/permissions", new { permissionIds = ids }, Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
    }

    [DbFact]
    public async Task SetRoles_OnSelf_Returns409CannotModifySelf()
    {
        var me = await _api.CreateUserAsync(roles: SystemRoles.SuperAdmin);
        var client = _api.AuthenticatedClient(await _api.GetTokenAsync(me.Email!, AuthApi.StrongPassword, "iam"));

        var response = await client.PutAsJsonAsync($"/api/v1/users/{me.Id}/roles", new { roleIds = new[] { await RoleIdAsync(SystemRoles.SuperAdmin) } }, Ct);

        response.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await Code(response)).ShouldBe("cannot_modify_self");
    }

    [DbFact]
    public async Task IamApplication_CannotAllowSelfRegistration_AndDefaultRoleWithIamPermissionsIsRejected()
    {
        var admin = await AdminClientAsync();
        var apps = await Json(await admin.GetAsync("/api/v1/applications", Ct));
        var iam = apps.EnumerateArray().Single(a => a.GetProperty("clientId").GetString() == "iam").GetProperty("id").GetGuid();

        var selfReg = await admin.PutAsJsonAsync($"/api/v1/applications/{iam}",
            new { name = "IAM", audience = KnownApplications.IamAudience, allowSelfRegistration = true, isActive = true }, Ct);
        selfReg.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await Code(selfReg)).ShouldBe("system_application");

        var role = await CreateRoleAsync(admin);
        (await admin.PutAsJsonAsync($"/api/v1/roles/{role}/permissions", new { permissionIds = new[] { await PermissionIdAsync(Permissions.Iam.UsersRead) } }, Ct))
            .StatusCode.ShouldBe(HttpStatusCode.NoContent);
        var slug = "a" + Guid.NewGuid().ToString("N")[..12];
        var create = await admin.PostAsJsonAsync("/api/v1/applications",
            new { clientId = slug, name = "App", audience = $"{slug}-api", allowSelfRegistration = true, defaultRoleId = role }, Ct);
        create.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await Json(create)).GetProperty("errors").GetProperty("defaultRoleId")[0].GetString().ShouldBe("default_role_not_allowed");
    }

    [DbFact]
    public async Task RegisterUser_DoesNotAssignDefaultRoleWithIamPermissions()
    {
        var admin = await AdminClientAsync();
        var role = await CreateRoleAsync(admin);
        var app = await _api.CreateAppAsync(allowSelfRegistration: true);
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<IamDbContext>();
            var tracked = await db.ClientApplications.SingleAsync(a => a.Id == app.Id, Ct);
            tracked.SetDefaultRole(role);
            await db.SaveChangesAsync(Ct);
        }

        (await admin.PutAsJsonAsync($"/api/v1/roles/{role}/permissions", new { permissionIds = new[] { await PermissionIdAsync(Permissions.Iam.UsersRead) } }, Ct))
            .StatusCode.ShouldBe(HttpStatusCode.NoContent);
        var email = AuthApi.UniqueEmail("reg");

        (await _api.RegisterAsync(email, AuthApi.StrongPassword, app.ClientId)).StatusCode.ShouldBe(HttpStatusCode.Created);

        var user = await _api.GetUserAsync(email);
        (await Json(await admin.GetAsync($"/api/v1/users/{user.Id}", Ct))).GetProperty("roles").GetArrayLength().ShouldBe(0);
    }

    [DbFact]
    public async Task CreatePermission_InIamApp_IsGrantedToSuperAdmin()
    {
        var admin = await AdminClientAsync();
        var apps = await Json(await admin.GetAsync("/api/v1/applications", Ct));
        var iam = apps.EnumerateArray().Single(a => a.GetProperty("clientId").GetString() == "iam").GetProperty("id").GetGuid();
        var code = $"iam.t{Guid.NewGuid():N}"[..20];

        var created = await admin.PostAsJsonAsync("/api/v1/permissions", new { applicationId = iam, code, description = "d", group = "g" }, Ct);
        created.StatusCode.ShouldBe(HttpStatusCode.Created);

        var role = await Json(await admin.GetAsync($"/api/v1/roles/{await RoleIdAsync(SystemRoles.SuperAdmin)}", Ct));
        role.GetProperty("permissions").EnumerateArray().Select(p => p.GetProperty("code").GetString()).ShouldContain(code);
    }

    [DbFact]
    public async Task Applications_And_Permissions_GetById_AndLocationPointsThere()
    {
        var admin = await AdminClientAsync();
        var slug = "a" + Guid.NewGuid().ToString("N")[..12];
        var app = await admin.PostAsJsonAsync("/api/v1/applications", new { clientId = slug, name = "App", audience = $"{slug}-api", allowSelfRegistration = false }, Ct);
        app.StatusCode.ShouldBe(HttpStatusCode.Created);
        var appId = (await Json(app)).GetProperty("id").GetGuid();
        app.Headers.Location!.AbsolutePath.ShouldEndWith($"/api/v1/applications/{appId}");
        (await admin.GetAsync(app.Headers.Location, Ct)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await admin.GetAsync($"/api/v1/applications/{Guid.NewGuid()}", Ct)).StatusCode.ShouldBe(HttpStatusCode.NotFound);

        var perm = await admin.PostAsJsonAsync("/api/v1/permissions", new { applicationId = appId, code = $"{slug}.things.read", description = "d", group = "g" }, Ct);
        perm.StatusCode.ShouldBe(HttpStatusCode.Created);
        var permId = (await Json(perm)).GetProperty("id").GetGuid();
        perm.Headers.Location!.AbsolutePath.ShouldEndWith($"/api/v1/permissions/{permId}");
        (await admin.GetAsync(perm.Headers.Location, Ct)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await admin.GetAsync($"/api/v1/permissions/{Guid.NewGuid()}", Ct)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }
}
