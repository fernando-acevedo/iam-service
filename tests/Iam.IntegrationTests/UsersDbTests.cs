using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Iam.Domain.Constants;
using Iam.Domain.Entities;
using Iam.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Iam.IntegrationTests;

[Collection("db")]
public class UsersDbTests(SqlServerApiFactory factory)
{
    private readonly AuthApi _api = new(factory);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private async Task<HttpClient> AdminClientAsync() =>
        _api.AuthenticatedClient(await _api.GetTokenAsync(SqlServerApiFactory.AdminEmail, SqlServerApiFactory.AdminPassword, "iam"));

    /// <summary>Crea un SuperAdmin propio del test y devuelve su cliente autenticado (el seed admin sigue activo, así que no es "el último").</summary>
    private async Task<(User User, HttpClient Client)> NewSuperAdminAsync()
    {
        var user = await _api.CreateUserAsync(roles: SystemRoles.SuperAdmin);
        return (user, _api.AuthenticatedClient(await _api.GetTokenAsync(user.Email!, AuthApi.StrongPassword, "iam")));
    }

    private async Task<Guid> RoleIdAsync(string name)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<IamDbContext>().Roles.Where(r => r.Name == name).Select(r => r.Id).SingleAsync(Ct);
    }

    private static async Task<JsonElement> Json(HttpResponseMessage r) => await r.Content.ReadFromJsonAsync<JsonElement>(Ct);

    private static async Task<string?> Code(HttpResponseMessage r) => (await Json(r)).GetProperty("code").GetString();

    [DbFact]
    public async Task List_PaginatesAndFilters()
    {
        var tag = Guid.NewGuid().ToString("N");
        var viewer = await RoleIdAsync(SystemRoles.InventoryViewer);
        for (var i = 0; i < 3; i++)
        {
            await _api.CreateUserAsync($"list{i}-{tag}@test.local", roles: SystemRoles.InventoryViewer);
        }

        await _api.CreateUserAsync($"list3-{tag}@test.local", isActive: false);
        var admin = await AdminClientAsync();

        var page1 = await Json(await admin.GetAsync($"/api/v1/users?search={tag}&pageSize=3&page=1", Ct));
        page1.GetProperty("totalCount").GetInt32().ShouldBe(4);
        page1.GetProperty("page").GetInt32().ShouldBe(1);
        page1.GetProperty("pageSize").GetInt32().ShouldBe(3);
        page1.GetProperty("items").GetArrayLength().ShouldBe(3);
        var emails = page1.GetProperty("items").EnumerateArray().Select(x => x.GetProperty("email").GetString()).ToList();
        emails.ShouldBe(emails.Order().ToList());
        page1.GetProperty("items")[0].TryGetProperty("passwordHash", out _).ShouldBeFalse();

        var page2 = await Json(await admin.GetAsync($"/api/v1/users?search={tag}&pageSize=3&page=2", Ct));
        page2.GetProperty("items").GetArrayLength().ShouldBe(1);

        var inactive = await Json(await admin.GetAsync($"/api/v1/users?search={tag}&isActive=false", Ct));
        inactive.GetProperty("totalCount").GetInt32().ShouldBe(1);

        var byRole = await Json(await admin.GetAsync($"/api/v1/users?search={tag}&roleId={viewer}", Ct));
        byRole.GetProperty("totalCount").GetInt32().ShouldBe(3);
        byRole.GetProperty("items")[0].GetProperty("roles")[0].GetString().ShouldBe(SystemRoles.InventoryViewer);

        (await admin.GetAsync("/api/v1/users?pageSize=101", Ct)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await admin.GetAsync("/api/v1/users?page=0", Ct)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
    }

    [DbFact]
    public async Task List_ViewerForbidden_AdminOk()
    {
        var viewer = await _api.CreateUserAsync(roles: SystemRoles.InventoryViewer);
        var viewerClient = _api.AuthenticatedClient(await _api.GetTokenAsync(viewer.Email!, AuthApi.StrongPassword, "iam"));

        (await viewerClient.GetAsync("/api/v1/users", Ct)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await (await AdminClientAsync()).GetAsync("/api/v1/users", Ct)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [DbFact]
    public async Task Get_Unknown_Returns404_Known_ReturnsDetail()
    {
        var admin = await AdminClientAsync();
        var response = await admin.GetAsync($"/api/v1/users/{Guid.NewGuid()}", Ct);
        response.StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await Code(response)).ShouldBe("user_not_found");

        var user = await _api.CreateUserAsync(roles: SystemRoles.InventoryViewer);
        var detail = await Json(await admin.GetAsync($"/api/v1/users/{user.Id}", Ct));
        detail.GetProperty("roles")[0].GetProperty("name").GetString().ShouldBe(SystemRoles.InventoryViewer);
        detail.GetProperty("roles")[0].GetProperty("id").GetGuid().ShouldNotBe(Guid.Empty);
        detail.GetProperty("isLockedOut").GetBoolean().ShouldBeFalse();
    }

    [DbFact]
    public async Task Create_Returns201WithLocation_AndUserCanLogin_DuplicateIs409()
    {
        var admin = await AdminClientAsync();
        var email = AuthApi.UniqueEmail("new");
        var viewer = await RoleIdAsync(SystemRoles.InventoryViewer);
        var body = new { email, firstName = "N", lastName = "U", password = AuthApi.StrongPassword, roleIds = new[] { viewer } };

        var response = await admin.PostAsJsonAsync("/api/v1/users", body, Ct);

        response.StatusCode.ShouldBe(HttpStatusCode.Created);
        var id = (await Json(response)).GetProperty("id").GetGuid();
        response.Headers.Location!.AbsolutePath.ShouldEndWith($"/api/v1/users/{id}");
        (await admin.GetAsync(response.Headers.Location, Ct)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await _api.LoginAsync(email, AuthApi.StrongPassword)).StatusCode.ShouldBe(HttpStatusCode.OK);

        var dup = await admin.PostAsJsonAsync("/api/v1/users", body, Ct);
        dup.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await Code(dup)).ShouldBe("email_already_registered");
    }

    [DbFact]
    public async Task Create_UnknownRole_Or_WeakPassword_Returns400()
    {
        var admin = await AdminClientAsync();
        var unknown = await admin.PostAsJsonAsync("/api/v1/users",
            new { email = AuthApi.UniqueEmail(), firstName = "N", lastName = "U", password = AuthApi.StrongPassword, roleIds = new[] { Guid.NewGuid() } }, Ct);
        unknown.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await Json(unknown)).GetProperty("errors").TryGetProperty("roleIds", out _).ShouldBeTrue();

        var weak = await admin.PostAsJsonAsync("/api/v1/users",
            new { email = AuthApi.UniqueEmail(), firstName = "N", lastName = "U", password = "short", roleIds = Array.Empty<Guid>() }, Ct);
        weak.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await Json(weak)).GetProperty("errors").TryGetProperty("password", out _).ShouldBeTrue();
    }

    [DbFact]
    public async Task Update_ChangesNames_AndCanDeactivate()
    {
        var admin = await AdminClientAsync();
        var user = await _api.CreateUserAsync();

        var response = await admin.PutAsJsonAsync($"/api/v1/users/{user.Id}", new { firstName = "Grace", lastName = "Hopper", isActive = true }, Ct);
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await Json(response)).GetProperty("firstName").GetString().ShouldBe("Grace");

        (await admin.PutAsJsonAsync($"/api/v1/users/{user.Id}", new { firstName = "Grace", lastName = "Hopper", isActive = false }, Ct))
            .StatusCode.ShouldBe(HttpStatusCode.OK);
        (await _api.LoginAsync(user.Email!, AuthApi.StrongPassword)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [DbFact]
    public async Task SetRoles_ReplacesSet_AndNextLoginReflectsPermissions()
    {
        var admin = await AdminClientAsync();
        var user = await _api.CreateUserAsync(roles: SystemRoles.InventoryViewer);
        (await _api.LoginAsync(user.Email!, AuthApi.StrongPassword)).StatusCode.ShouldBe(HttpStatusCode.OK);
        var superAdmin = await RoleIdAsync(SystemRoles.SuperAdmin);

        (await admin.PutAsJsonAsync($"/api/v1/users/{user.Id}/roles", new { roleIds = new[] { superAdmin } }, Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        var detail = await Json(await admin.GetAsync($"/api/v1/users/{user.Id}", Ct));
        detail.GetProperty("roles").GetArrayLength().ShouldBe(1);
        detail.GetProperty("roles")[0].GetProperty("name").GetString().ShouldBe(SystemRoles.SuperAdmin);
        var token = await _api.GetTokenAsync(user.Email!, AuthApi.StrongPassword, "iam");
        (await _api.AuthenticatedClient(token).GetAsync("/api/v1/users", Ct)).StatusCode.ShouldBe(HttpStatusCode.OK);

        (await admin.PutAsJsonAsync($"/api/v1/users/{user.Id}/roles", new { roleIds = Array.Empty<Guid>() }, Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        var token2 = await _api.GetTokenAsync(user.Email!, AuthApi.StrongPassword, "iam");
        (await _api.AuthenticatedClient(token2).GetAsync("/api/v1/users", Ct)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);

        var bad = await admin.PutAsJsonAsync($"/api/v1/users/{user.Id}/roles", new { roleIds = new[] { Guid.NewGuid() } }, Ct);
        bad.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
    }

    [DbFact]
    public async Task Delete_DeactivatesIdempotently_AndLoginFails()
    {
        var admin = await AdminClientAsync();
        var user = await _api.CreateUserAsync();

        (await admin.DeleteAsync($"/api/v1/users/{user.Id}", Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await admin.DeleteAsync($"/api/v1/users/{user.Id}", Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        (await _api.LoginAsync(user.Email!, AuthApi.StrongPassword)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Json(await admin.GetAsync($"/api/v1/users/{user.Id}", Ct))).GetProperty("isActive").GetBoolean().ShouldBeFalse();
        (await admin.DeleteAsync($"/api/v1/users/{Guid.NewGuid()}", Ct)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }

    [DbFact]
    public async Task LockUnlock_BlocksThenRestoresLogin()
    {
        var admin = await AdminClientAsync();
        var user = await _api.CreateUserAsync();

        (await admin.PostAsJsonAsync($"/api/v1/users/{user.Id}/lock", new { }, Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await _api.LoginAsync(user.Email!, AuthApi.StrongPassword)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Json(await admin.GetAsync($"/api/v1/users/{user.Id}", Ct))).GetProperty("isLockedOut").GetBoolean().ShouldBeTrue();

        (await admin.PostAsync($"/api/v1/users/{user.Id}/unlock", null, Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await _api.LoginAsync(user.Email!, AuthApi.StrongPassword)).StatusCode.ShouldBe(HttpStatusCode.OK);

        var past = await admin.PostAsJsonAsync($"/api/v1/users/{user.Id}/lock", new { until = DateTimeOffset.UtcNow.AddMinutes(-1) }, Ct);
        past.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
    }

    [DbFact]
    public async Task LastSuperAdmin_CannotBeDeactivatedLockedOrLoseRole_Returns409()
    {
        // Los tests de la colección "db" corren en serie: se deja al seed admin como único SuperAdmin activo y se restaura al final.
        // El actor es un usuario NO SuperAdmin (con iam.users.manage) que sigue activo durante todo el test.
        var (_, actor) = await _api.CreateActorAsync(Permissions.Iam.UsersManage);
        var admin = await AdminClientAsync();
        var adminUser = await _api.GetUserAsync(SqlServerApiFactory.AdminEmail);
        var deactivated = await SetOtherSuperAdminsActiveAsync(adminUser.Id);
        try
        {
            var update = await actor.PutAsJsonAsync($"/api/v1/users/{adminUser.Id}", new { firstName = "A", lastName = "B", isActive = false }, Ct);
            update.StatusCode.ShouldBe(HttpStatusCode.Conflict);
            (await Code(update)).ShouldBe("last_superadmin");

            var delete = await actor.DeleteAsync($"/api/v1/users/{adminUser.Id}", Ct);
            (await Code(delete)).ShouldBe("last_superadmin");

            var lockResponse = await actor.PostAsJsonAsync($"/api/v1/users/{adminUser.Id}/lock", new { }, Ct);
            (await Code(lockResponse)).ShouldBe("last_superadmin");

            // Quitar el rol al último SuperAdmin: la regla last_superadmin se evalúa antes que la anti-escalada.
            var viewer = await RoleIdAsync(SystemRoles.InventoryViewer);
            var roles = await actor.PutAsJsonAsync($"/api/v1/users/{adminUser.Id}/roles", new { roleIds = new[] { viewer } }, Ct);
            roles.StatusCode.ShouldBe(HttpStatusCode.Conflict);
            (await Code(roles)).ShouldBe("last_superadmin");

            (await admin.GetAsync("/api/v1/users", Ct)).StatusCode.ShouldBe(HttpStatusCode.OK);
        }
        finally
        {
            await SetUsersActiveAsync(deactivated, true);
        }
    }

    [DbFact]
    public async Task LastSuperAdmin_ConcurrentDeactivations_ExactlyOneSucceeds()
    {
        var (_, actor) = await _api.CreateActorAsync(Permissions.Iam.UsersManage);
        var s1 = await _api.CreateUserAsync(roles: SystemRoles.SuperAdmin);
        var s2 = await _api.CreateUserAsync(roles: SystemRoles.SuperAdmin);
        var deactivated = await SetOtherSuperAdminsActiveAsync(s1.Id, s2.Id);
        try
        {
            var responses = await Task.WhenAll(
                actor.DeleteAsync($"/api/v1/users/{s1.Id}", Ct),
                actor.DeleteAsync($"/api/v1/users/{s2.Id}", Ct));

            responses.Count(r => r.StatusCode == HttpStatusCode.NoContent).ShouldBe(1);
            var loser = responses.Single(r => r.StatusCode == HttpStatusCode.Conflict);
            (await Code(loser)).ShouldBe("last_superadmin");
        }
        finally
        {
            await SetUsersActiveAsync(deactivated, true);
            await SetUsersActiveAsync([s1.Id, s2.Id], false);
        }
    }

    [DbFact]
    public async Task List_Search_EscapesLikeWildcards()
    {
        var tag = Guid.NewGuid().ToString("N");
        var admin = await AdminClientAsync();
        var viewer = await RoleIdAsync(SystemRoles.InventoryViewer);
        foreach (var first in new[] { $"{tag}%x", $"{tag}Zx", $"{tag}_y", $"{tag}Ay", $"{tag}[a]" })
        {
            var created = await admin.PostAsJsonAsync("/api/v1/users",
                new { email = AuthApi.UniqueEmail("like"), firstName = first, lastName = "L", password = AuthApi.StrongPassword, roleIds = new[] { viewer } }, Ct);
            created.StatusCode.ShouldBe(HttpStatusCode.Created);
        }

        foreach (var term in new[] { $"{tag}%x", $"{tag}_y", $"{tag}[a]" })
        {
            var page = await Json(await admin.GetAsync($"/api/v1/users?search={Uri.EscapeDataString(term)}", Ct));
            page.GetProperty("totalCount").GetInt32().ShouldBe(1);
            page.GetProperty("items")[0].GetProperty("firstName").GetString().ShouldBe(term);
        }
    }

    private async Task<List<Guid>> SetOtherSuperAdminsActiveAsync(params Guid[] keepIds)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<IamDbContext>();
        var superRole = await db.Roles.SingleAsync(r => r.Name == SystemRoles.SuperAdmin, Ct);
        var ids = await (from ur in db.UserRoles
                         join u in db.Users on ur.UserId equals u.Id
                         where ur.RoleId == superRole.Id && !keepIds.Contains(u.Id) && u.IsActive
                         select u.Id).ToListAsync(Ct);
        await SetUsersActiveAsync(ids, false);
        return ids;
    }

    private async Task SetUsersActiveAsync(List<Guid> ids, bool active)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<IamDbContext>();
        await db.Users.Where(u => ids.Contains(u.Id)).ExecuteUpdateAsync(u => u.SetProperty(x => x.IsActive, active), Ct);
    }

    [DbFact]
    public async Task CannotModifySelf_Returns409()
    {
        var (me, client) = await NewSuperAdminAsync();

        var delete = await client.DeleteAsync($"/api/v1/users/{me.Id}", Ct);
        delete.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await Code(delete)).ShouldBe("cannot_modify_self");

        var update = await client.PutAsJsonAsync($"/api/v1/users/{me.Id}", new { firstName = "A", lastName = "B", isActive = false }, Ct);
        (await Code(update)).ShouldBe("cannot_modify_self");

        var lockResponse = await client.PostAsJsonAsync($"/api/v1/users/{me.Id}/lock", new { }, Ct);
        lockResponse.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await Code(lockResponse)).ShouldBe("cannot_modify_self");
    }
}
