using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Iam.Domain.Constants;
using Iam.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Iam.IntegrationTests;

[Collection("db")]
public class AdminDbTests(SqlServerApiFactory factory)
{
    private readonly AuthApi _api = new(factory);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private async Task<HttpClient> AdminClientAsync() =>
        _api.AuthenticatedClient(await _api.GetTokenAsync(SqlServerApiFactory.AdminEmail, SqlServerApiFactory.AdminPassword, "iam"));

    private static async Task<JsonElement> Json(HttpResponseMessage r) => await r.Content.ReadFromJsonAsync<JsonElement>(Ct);

    private static async Task<string?> Code(HttpResponseMessage r) => (await Json(r)).GetProperty("code").GetString();

    private static string Slug() => "a" + Guid.NewGuid().ToString("N")[..12];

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

    private async Task<Guid> AppIdAsync(string clientId)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<IamDbContext>().ClientApplications.Where(a => a.ClientId == clientId).Select(a => a.Id).SingleAsync(Ct);
    }

    private static JsonElement Payload(string jwt)
    {
        var part = jwt.Split('.')[1].Replace('-', '+').Replace('_', '/');
        part = part.PadRight(part.Length + ((4 - (part.Length % 4)) % 4), '=');
        return JsonDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(part))).RootElement;
    }

    private async Task<JsonElement> LoginPayloadAsync(string email, string clientId) =>
        Payload(await _api.GetTokenAsync(email, AuthApi.StrongPassword, clientId));

    private static IEnumerable<string> Perms(JsonElement payload) =>
        payload.TryGetProperty("perm", out var p)
            ? p.ValueKind == JsonValueKind.Array ? p.EnumerateArray().Select(x => x.GetString()!).ToList() : [p.GetString()!]
            : [];

    private async Task<Guid> CreateRoleAsync(HttpClient admin, string? name = null)
    {
        var r = await admin.PostAsJsonAsync("/api/v1/roles", new { name = name ?? "role-" + Slug(), description = "d" }, Ct);
        r.StatusCode.ShouldBe(HttpStatusCode.Created);
        return (await Json(r)).GetProperty("id").GetGuid();
    }

    [DbFact]
    public async Task NonAdmin_Gets403_OnAllAdminControllers()
    {
        var user = await _api.CreateUserAsync(roles: SystemRoles.InventoryViewer);
        var client = _api.AuthenticatedClient(await _api.GetTokenAsync(user.Email!, AuthApi.StrongPassword, "iam"));

        foreach (var path in new[] { "roles", "permissions", "applications" })
        {
            (await client.GetAsync($"/api/v1/{path}", Ct)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        }

        (await client.PostAsJsonAsync("/api/v1/roles", new { name = "x", description = "y" }, Ct)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
    }

    [DbFact]
    public async Task Role_Crud_AssignPermissions_ReflectedInLogin()
    {
        var admin = await AdminClientAsync();
        var name = "role-" + Slug();
        var create = await admin.PostAsJsonAsync("/api/v1/roles", new { name, description = "desc" }, Ct);
        create.StatusCode.ShouldBe(HttpStatusCode.Created);
        var id = (await Json(create)).GetProperty("id").GetGuid();
        create.Headers.Location!.AbsolutePath.ShouldEndWith($"/api/v1/roles/{id}");

        (await Code(await admin.PostAsJsonAsync("/api/v1/roles", new { name, description = "x" }, Ct))).ShouldBe("role_name_taken");

        var renamed = name + "-2";
        var put = await admin.PutAsJsonAsync($"/api/v1/roles/{id}", new { name = renamed, description = "new" }, Ct);
        put.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await Json(put)).GetProperty("name").GetString().ShouldBe(renamed);

        var items = await PermissionIdAsync(Permissions.Inventory.ItemsRead);
        var set = await admin.PutAsJsonAsync($"/api/v1/roles/{id}/permissions", new { permissionIds = new[] { items } }, Ct);
        set.StatusCode.ShouldBe(HttpStatusCode.NoContent);

        var detail = await Json(await admin.GetAsync($"/api/v1/roles/{id}", Ct));
        detail.GetProperty("permissions")[0].GetProperty("code").GetString().ShouldBe(Permissions.Inventory.ItemsRead);
        detail.GetProperty("permissions")[0].GetProperty("applicationClientId").GetString().ShouldBe("inventory");

        var user = await _api.CreateUserAsync(roles: renamed);
        Perms(await LoginPayloadAsync(user.Email!, "inventory")).ShouldBe([Permissions.Inventory.ItemsRead]);

        var list = await Json(await admin.GetAsync("/api/v1/roles", Ct));
        var row = list.EnumerateArray().Single(x => x.GetProperty("id").GetGuid() == id);
        row.GetProperty("userCount").GetInt32().ShouldBe(1);
        row.GetProperty("permissionCount").GetInt32().ShouldBe(1);

        var bad = await admin.PutAsJsonAsync($"/api/v1/roles/{id}/permissions", new { permissionIds = new[] { Guid.NewGuid() } }, Ct);
        bad.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await Json(bad)).GetProperty("errors").TryGetProperty("permissionIds", out _).ShouldBeTrue();

        var inUse = await admin.DeleteAsync($"/api/v1/roles/{id}", Ct);
        inUse.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await Code(inUse)).ShouldBe("role_in_use");

        var free = await CreateRoleAsync(admin);
        (await admin.DeleteAsync($"/api/v1/roles/{free}", Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await admin.GetAsync($"/api/v1/roles/{free}", Ct)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }

    [DbFact]
    public async Task SystemRole_RenameDeleteAndSuperAdminPermissions_Conflict()
    {
        var admin = await AdminClientAsync();
        var viewer = await RoleIdAsync(SystemRoles.InventoryViewer);
        var superAdmin = await RoleIdAsync(SystemRoles.SuperAdmin);

        var rename = await admin.PutAsJsonAsync($"/api/v1/roles/{viewer}", new { name = "Other", description = "d" }, Ct);
        rename.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await Code(rename)).ShouldBe("system_role");

        (await admin.PutAsJsonAsync($"/api/v1/roles/{viewer}", new { name = SystemRoles.InventoryViewer, description = "Solo lectura" }, Ct))
            .StatusCode.ShouldBe(HttpStatusCode.OK);

        (await Code(await admin.DeleteAsync($"/api/v1/roles/{viewer}", Ct))).ShouldBe("system_role");

        var perms = await admin.PutAsJsonAsync($"/api/v1/roles/{superAdmin}/permissions", new { permissionIds = Array.Empty<Guid>() }, Ct);
        perms.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await Code(perms)).ShouldBe("system_role");
    }

    [DbFact]
    public async Task Permission_Rules()
    {
        var admin = await AdminClientAsync();
        var inventory = await AppIdAsync("inventory");
        var code = $"inventory.t{Slug()}.read";

        var wrongPrefix = await admin.PostAsJsonAsync("/api/v1/permissions", new { applicationId = inventory, code = $"other.{Slug()}.read", description = "d", group = "g" }, Ct);
        wrongPrefix.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await Json(wrongPrefix)).GetProperty("errors").TryGetProperty("code", out _).ShouldBeTrue();

        (await admin.PostAsJsonAsync("/api/v1/permissions", new { applicationId = Guid.NewGuid(), code, description = "d", group = "g" }, Ct))
            .StatusCode.ShouldBe(HttpStatusCode.BadRequest);

        var created = await admin.PostAsJsonAsync("/api/v1/permissions", new { applicationId = inventory, code, description = "d", group = "g" }, Ct);
        created.StatusCode.ShouldBe(HttpStatusCode.Created);
        var id = (await Json(created)).GetProperty("id").GetGuid();

        var dup = await admin.PostAsJsonAsync("/api/v1/permissions", new { applicationId = inventory, code, description = "d", group = "g" }, Ct);
        dup.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await Code(dup)).ShouldBe("permission_code_taken");

        var list = await Json(await admin.GetAsync($"/api/v1/permissions?applicationId={inventory}", Ct));
        var codes = list.EnumerateArray().Select(x => x.GetProperty("code").GetString()!).ToList();
        codes.ShouldContain(code);
        codes.ShouldBe(codes.Order(StringComparer.Ordinal).ToList());
        codes.ShouldAllBe(c => c.StartsWith("inventory."));

        var role = await CreateRoleAsync(admin);
        (await admin.PutAsJsonAsync($"/api/v1/roles/{role}/permissions", new { permissionIds = new[] { id } }, Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        var inUse = await admin.DeleteAsync($"/api/v1/permissions/{id}", Ct);
        inUse.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await Code(inUse)).ShouldBe("permission_in_use");

        (await admin.PutAsJsonAsync($"/api/v1/roles/{role}/permissions", new { permissionIds = Array.Empty<Guid>() }, Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await admin.DeleteAsync($"/api/v1/permissions/{id}", Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        var system = await admin.DeleteAsync($"/api/v1/permissions/{await PermissionIdAsync(Permissions.Iam.AuditRead)}", Ct);
        system.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await Code(system)).ShouldBe("system_permission");
    }

    [DbFact]
    public async Task NewApplication_FullFlow_LoginUsesNewAudienceAndPermission()
    {
        var admin = await AdminClientAsync();
        var clientId = Slug();
        var audience = $"{clientId}-api";
        var create = await admin.PostAsJsonAsync("/api/v1/applications", new { clientId, name = "App", audience, allowSelfRegistration = false }, Ct);
        create.StatusCode.ShouldBe(HttpStatusCode.Created);
        var appId = (await Json(create)).GetProperty("id").GetGuid();

        var code = $"{clientId}.things.read";
        var perm = await admin.PostAsJsonAsync("/api/v1/permissions", new { applicationId = appId, code, description = "d", group = "g" }, Ct);
        perm.StatusCode.ShouldBe(HttpStatusCode.Created);
        var permId = (await Json(perm)).GetProperty("id").GetGuid();

        var roleName = "role-" + Slug();
        var roleId = await CreateRoleAsync(admin, roleName);
        (await admin.PutAsJsonAsync($"/api/v1/roles/{roleId}/permissions", new { permissionIds = new[] { permId } }, Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        var user = await _api.CreateUserAsync(roles: roleName);
        var payload = await LoginPayloadAsync(user.Email!, clientId);
        payload.GetProperty("aud").ToString().ShouldContain(audience);
        Perms(payload).ShouldBe([code]);

        var appsResp = await admin.GetAsync("/api/v1/applications", Ct);
        appsResp.StatusCode.ShouldBe(HttpStatusCode.OK);
        var apps = await Json(appsResp);
        apps.EnumerateArray().Single(a => a.GetProperty("id").GetGuid() == appId).GetProperty("permissionCount").GetInt32().ShouldBe(1);
    }

    [DbFact]
    public async Task Application_SelfRegistrationWithDefaultRole_AssignsRole()
    {
        var admin = await AdminClientAsync();
        var viewer = await RoleIdAsync(SystemRoles.InventoryViewer);
        var clientId = Slug();
        var create = await admin.PostAsJsonAsync("/api/v1/applications",
            new { clientId, name = "App", audience = $"{clientId}-api", allowSelfRegistration = true, defaultRoleId = viewer }, Ct);
        create.StatusCode.ShouldBe(HttpStatusCode.Created);

        var email = AuthApi.UniqueEmail("reg");
        (await _api.RegisterAsync(email, AuthApi.StrongPassword, clientId)).StatusCode.ShouldBe(HttpStatusCode.Created);
        var user = await _api.GetUserAsync(email);
        var detail = await Json(await admin.GetAsync($"/api/v1/users/{user.Id}", Ct));
        detail.GetProperty("roles")[0].GetProperty("name").GetString().ShouldBe(SystemRoles.InventoryViewer);
    }

    [DbFact]
    public async Task Application_Validation_Duplicates_AndSystemApplication()
    {
        var admin = await AdminClientAsync();
        var clientId = Slug();
        var audience = $"{clientId}-api";
        object Body(string c, string a, Guid? role = null) => new { clientId = c, name = "App", audience = a, allowSelfRegistration = false, defaultRoleId = role };

        (await admin.PostAsJsonAsync("/api/v1/applications", Body("Bad_Id", "x-" + Slug()), Ct)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await admin.PostAsJsonAsync("/api/v1/applications", Body(Slug(), "x-" + Slug(), Guid.NewGuid()), Ct)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await admin.PostAsJsonAsync("/api/v1/applications", Body(Slug(), "x-" + Slug(), await RoleIdAsync(SystemRoles.SuperAdmin)), Ct))
            .StatusCode.ShouldBe(HttpStatusCode.BadRequest);

        (await admin.PostAsJsonAsync("/api/v1/applications", Body(clientId, audience), Ct)).StatusCode.ShouldBe(HttpStatusCode.Created);
        var dupClient = await admin.PostAsJsonAsync("/api/v1/applications", Body(clientId, "x-" + Slug()), Ct);
        dupClient.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await Code(dupClient)).ShouldBe("client_id_taken");
        var dupAud = await admin.PostAsJsonAsync("/api/v1/applications", Body(Slug(), audience), Ct);
        dupAud.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await Code(dupAud)).ShouldBe("audience_taken");

        var iam = await AppIdAsync("iam");
        var deact = await admin.PutAsJsonAsync($"/api/v1/applications/{iam}",
            new { name = "IAM", audience = KnownApplications.IamAudience, allowSelfRegistration = false, isActive = false }, Ct);
        deact.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await Code(deact)).ShouldBe("system_application");
        var aud = await admin.PutAsJsonAsync($"/api/v1/applications/{iam}",
            new { name = "IAM", audience = "other-aud", allowSelfRegistration = false, isActive = true }, Ct);
        (await Code(aud)).ShouldBe("system_application");
        (await admin.PutAsJsonAsync($"/api/v1/applications/{iam}",
            new { name = "IAM", audience = KnownApplications.IamAudience, allowSelfRegistration = false, isActive = true }, Ct)).StatusCode.ShouldBe(HttpStatusCode.OK);

        var other = await Json(await admin.GetAsync("/api/v1/applications", Ct));
        var newId = other.EnumerateArray().Single(a => a.GetProperty("clientId").GetString() == clientId).GetProperty("id").GetGuid();
        var upd = await admin.PutAsJsonAsync($"/api/v1/applications/{newId}",
            new { name = "Renamed", audience = audience + "-v2", allowSelfRegistration = true, isActive = false }, Ct);
        upd.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await Json(upd)).GetProperty("isActive").GetBoolean().ShouldBeFalse();
        (await admin.PutAsJsonAsync($"/api/v1/applications/{Guid.NewGuid()}",
            new { name = "n", audience = "a", allowSelfRegistration = true, isActive = true }, Ct)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }
}
