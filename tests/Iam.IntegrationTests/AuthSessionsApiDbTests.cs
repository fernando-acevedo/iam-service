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

/// <summary>Refresh, logout, logout-all, change-password y sesiones admin, end-to-end por HTTP.</summary>
[Collection("db")]
public class AuthSessionsApiDbTests(SqlServerApiFactory factory)
{
    // El access token del cliente "iam" es el único aceptado por la API del IAM (/me, logout-all, change-password, admin).
    private const string Client = "iam";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private readonly AuthApi _api = new(factory);

    private sealed record Tokens(string Access, string Refresh);

    private async Task<(User User, Tokens Tokens)> NewSessionAsync(string clientId = Client, params string[] roles)
    {
        var user = await _api.CreateUserAsync(roles: roles);
        return (user, await LoginAsync(user.Email!, AuthApi.StrongPassword, clientId));
    }

    private async Task<Tokens> LoginAsync(string email, string password, string clientId = Client)
    {
        var response = await _api.LoginAsync(email, password, clientId);
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        return await ReadTokensAsync(response);
    }

    private static async Task<Tokens> ReadTokensAsync(HttpResponseMessage response)
    {
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(Ct);
        return new Tokens(body.GetProperty("accessToken").GetString()!, body.GetProperty("refreshToken").GetString()!);
    }

    private Task<HttpResponseMessage> RefreshAsync(string refresh, string clientId = Client) =>
        _api.Client.PostAsJsonAsync("/api/v1/auth/refresh", new { refreshToken = refresh, clientId }, Ct);

    private Task<HttpResponseMessage> LogoutAsync(string refresh) =>
        _api.Client.PostAsJsonAsync("/api/v1/auth/logout", new { refreshToken = refresh }, Ct);

    private static async Task<string?> CodeAsync(HttpResponseMessage response) =>
        (await response.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("code").GetString();

    private async Task<HttpClient> AdminClientAsync() =>
        _api.AuthenticatedClient(await _api.GetTokenAsync(SqlServerApiFactory.AdminEmail, SqlServerApiFactory.AdminPassword, "iam"));

    private async Task UpdateTokensAsync(Guid userId, Action<Microsoft.EntityFrameworkCore.Query.UpdateSettersBuilder<RefreshToken>> set, bool onlyRevoked = false)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<IamDbContext>();
        await db.RefreshTokens.Where(t => t.UserId == userId && (!onlyRevoked || t.RevokedAt != null)).ExecuteUpdateAsync(set, Ct);
    }

    [DbFact]
    public async Task Refresh_ReturnsNewWorkingPair_AndOldTokenGets409WithinGrace()
    {
        var (_, first) = await NewSessionAsync();

        var response = await RefreshAsync(first.Refresh);

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var second = await ReadTokensAsync(response);
        second.Refresh.ShouldNotBe(first.Refresh);
        (await _api.MeAsync(second.Access)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await RefreshAsync(second.Refresh)).StatusCode.ShouldBe(HttpStatusCode.OK);

        var reuse = await RefreshAsync(first.Refresh);
        reuse.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await CodeAsync(reuse)).ShouldBe("refresh_token_already_rotated");
    }

    [DbFact]
    public async Task Refresh_OldTokenOutsideGrace_Gets401_AndRevokesActiveToken()
    {
        var (user, first) = await NewSessionAsync();
        var second = await ReadTokensAsync(await RefreshAsync(first.Refresh));
        await UpdateTokensAsync(user.Id, s => s.SetProperty(t => t.RevokedAt, DateTimeOffset.UtcNow.AddMinutes(-5)), onlyRevoked: true);

        var reuse = await RefreshAsync(first.Refresh);

        reuse.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await CodeAsync(reuse)).ShouldBe("invalid_refresh_token");
        (await RefreshAsync(second.Refresh)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [DbFact]
    public async Task Refresh_WithDifferentClientId_Gets401()
    {
        var (_, tokens) = await NewSessionAsync();

        var response = await RefreshAsync(tokens.Refresh, "inventory");

        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await CodeAsync(response)).ShouldBe("invalid_refresh_token");
    }

    [DbFact]
    public async Task Refresh_AfterRolesChange_Gets401_AndNewLoginHasNewPermissions()
    {
        var (user, tokens) = await NewSessionAsync("inventory", SystemRoles.InventoryViewer);
        var before = PermsOf(tokens.Access);
        Guid roleId;
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<IamDbContext>();
            roleId = await db.Roles.Where(r => r.Name == SystemRoles.InventoryManager).Select(r => r.Id).SingleAsync(Ct);
        }

        var admin = await AdminClientAsync();
        (await admin.PutAsJsonAsync($"/api/v1/users/{user.Id}/roles", new { roleIds = new[] { roleId } }, Ct))
            .StatusCode.ShouldBe(HttpStatusCode.NoContent);

        (await RefreshAsync(tokens.Refresh, "inventory")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var relogin = await LoginAsync(user.Email!, AuthApi.StrongPassword, "inventory");
        var after = PermsOf(relogin.Access);
        after.ShouldNotBe(before);
        after.Length.ShouldBeGreaterThan(before.Length);
    }

    private static string[] PermsOf(string accessToken)
    {
        var payload = accessToken.Split('.')[1].Replace('-', '+').Replace('_', '/');
        payload = payload.PadRight(payload.Length + (4 - payload.Length % 4) % 4, '=');
        var claims = JsonDocument.Parse(Convert.FromBase64String(payload)).RootElement.GetProperty("perm");
        return claims.ValueKind == JsonValueKind.Array ? claims.EnumerateArray().Select(c => c.GetString()!).Order().ToArray() : [claims.GetString()!];
    }

    [DbFact]
    public async Task Logout_RevokesFamily_IsIdempotent_AndIgnoresUnknownTokens()
    {
        var (_, tokens) = await NewSessionAsync();

        (await LogoutAsync(tokens.Refresh)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await RefreshAsync(tokens.Refresh)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await LogoutAsync(tokens.Refresh)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await LogoutAsync("token-inventado-que-no-existe")).StatusCode.ShouldBe(HttpStatusCode.NoContent);
    }

    [DbFact]
    public async Task LogoutAll_RevokesEveryRefreshToken_AndCurrentAccessToken()
    {
        var (user, first) = await NewSessionAsync();
        var second = await LoginAsync(user.Email!, AuthApi.StrongPassword);
        (await _api.MeAsync(first.Access)).StatusCode.ShouldBe(HttpStatusCode.OK);

        var response = await _api.AuthenticatedClient(first.Access).PostAsync("/api/v1/auth/logout-all", null, Ct);

        response.StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await RefreshAsync(first.Refresh)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await RefreshAsync(second.Refresh)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var me = await _api.MeAsync(first.Access);
        me.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await CodeAsync(me)).ShouldBe("session_revoked");
    }

    [DbFact]
    public async Task LogoutAll_WithoutToken_Gets401()
    {
        (await _api.Client.PostAsync("/api/v1/auth/logout-all", null, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [DbFact]
    public async Task ChangePassword_Succeeds_RevokesAllSessions_AndNewPasswordLogsIn()
    {
        var (user, tokens) = await NewSessionAsync();
        const string newPassword = "N3w-Str0ng-Passw0rd!";

        var response = await _api.AuthenticatedClient(tokens.Access).PostAsJsonAsync(
            "/api/v1/auth/change-password", new { currentPassword = AuthApi.StrongPassword, newPassword }, Ct);

        response.StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await RefreshAsync(tokens.Refresh)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await _api.MeAsync(tokens.Access)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await _api.LoginAsync(user.Email!, AuthApi.StrongPassword, Client)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await _api.LoginAsync(user.Email!, newPassword, Client)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [DbFact]
    public async Task ChangePassword_WrongCurrentPassword_Gets400_AndRepeatedAttemptsLockTheUser()
    {
        var (user, tokens) = await NewSessionAsync();
        var client = _api.AuthenticatedClient(tokens.Access);

        var response = await client.PostAsJsonAsync(
            "/api/v1/auth/change-password", new { currentPassword = "incorrecta-1A!", newPassword = "N3w-Str0ng-Passw0rd!" }, Ct);

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(Ct);
        body.GetProperty("errors").TryGetProperty("currentPassword", out _).ShouldBeTrue();
        (await RefreshAsync(tokens.Refresh)).StatusCode.ShouldBe(HttpStatusCode.OK);

        for (var i = 0; i < 6; i++)
        {
            await client.PostAsJsonAsync("/api/v1/auth/change-password", new { currentPassword = "incorrecta-1A!", newPassword = "N3w-Str0ng-Passw0rd!" }, Ct);
        }

        (await _api.LoginAsync(user.Email!, AuthApi.StrongPassword, Client)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [DbFact]
    public async Task ChangePassword_WhenLockedOut_Gets400EvenWithCorrectPassword()
    {
        var (user, tokens) = await NewSessionAsync();
        var client = _api.AuthenticatedClient(tokens.Access);

        for (var i = 0; i < 5; i++)
        {
            (await client.PostAsJsonAsync("/api/v1/auth/change-password", new { currentPassword = "incorrecta-1A!", newPassword = "N3w-Str0ng-Passw0rd!" }, Ct))
                .StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        }

        var response = await client.PostAsJsonAsync(
            "/api/v1/auth/change-password", new { currentPassword = AuthApi.StrongPassword, newPassword = "N3w-Str0ng-Passw0rd!" }, Ct);

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await response.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("errors").TryGetProperty("currentPassword", out _).ShouldBeTrue();
        (await _api.LoginAsync(user.Email!, AuthApi.StrongPassword, Client)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [DbFact]
    public async Task AdminSessions_FamilyOfAnotherUser_Gets404_AndStaysActive()
    {
        var (userA, _) = await NewSessionAsync();
        var (userB, tokensB) = await NewSessionAsync();
        var admin = await AdminClientAsync();
        var listB = await admin.GetFromJsonAsync<JsonElement>($"/api/v1/users/{userB.Id}/sessions", Ct);
        var familyB = listB[0].GetProperty("familyId").GetGuid();

        (await admin.DeleteAsync($"/api/v1/users/{userA.Id}/sessions/{familyB}", Ct)).StatusCode.ShouldBe(HttpStatusCode.NotFound);

        (await RefreshAsync(tokensB.Refresh)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [DbFact]
    public async Task ChangePassword_WeakNewPassword_Gets400_AndKeepsSessions()
    {
        var (_, tokens) = await NewSessionAsync();

        var response = await _api.AuthenticatedClient(tokens.Access).PostAsJsonAsync(
            "/api/v1/auth/change-password", new { currentPassword = AuthApi.StrongPassword, newPassword = "abc" }, Ct);

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await RefreshAsync(tokens.Refresh)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [DbFact]
    public async Task AdminSessions_ListAndRevokeOneFamily()
    {
        var (user, first) = await NewSessionAsync();
        var second = await LoginAsync(user.Email!, AuthApi.StrongPassword);
        var rotated = await ReadTokensAsync(await RefreshAsync(first.Refresh));
        var admin = await AdminClientAsync();

        var list = await admin.GetFromJsonAsync<JsonElement>($"/api/v1/users/{user.Id}/sessions", Ct);

        list.GetArrayLength().ShouldBe(2);
        var item = list[0];
        item.GetProperty("applicationClientId").GetString().ShouldBe(Client);
        foreach (var name in new[] { "familyId", "createdAt", "lastIssuedAt", "expiresAt", "absoluteExpiresAt", "createdByIp", "userAgent" })
        {
            item.TryGetProperty(name, out _).ShouldBeTrue(name);
        }

        item.TryGetProperty("tokenHash", out _).ShouldBeFalse();
        var rotatedFamily = list.EnumerateArray().Single(e => e.GetProperty("lastIssuedAt").GetDateTimeOffset() >= e.GetProperty("createdAt").GetDateTimeOffset()
            && e.GetProperty("lastIssuedAt").GetDateTimeOffset() > e.GetProperty("createdAt").GetDateTimeOffset());
        var familyId = rotatedFamily.GetProperty("familyId").GetGuid();

        (await admin.DeleteAsync($"/api/v1/users/{user.Id}/sessions/{familyId}", Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        (await RefreshAsync(rotated.Refresh)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await RefreshAsync(second.Refresh)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await admin.GetFromJsonAsync<JsonElement>($"/api/v1/users/{user.Id}/sessions", Ct)).GetArrayLength().ShouldBe(1);
        (await admin.DeleteAsync($"/api/v1/users/{user.Id}/sessions/{Guid.NewGuid()}", Ct)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await admin.DeleteAsync($"/api/v1/users/{Guid.NewGuid()}/sessions/{familyId}", Ct)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }

    [DbFact]
    public async Task AdminSessions_WithoutPermission_Gets403()
    {
        var (_, noPermission) = await _api.CreateActorAsync(Permissions.Iam.AuditRead);
        var (user, _) = await NewSessionAsync();

        (await noPermission.GetAsync($"/api/v1/users/{user.Id}/sessions", Ct)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await noPermission.DeleteAsync($"/api/v1/users/{user.Id}/sessions/{Guid.NewGuid()}", Ct)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
    }

    [DbFact]
    public async Task Refresh_InvalidBody_Gets400()
    {
        var response = await _api.Client.PostAsJsonAsync("/api/v1/auth/refresh", new { clientId = Client }, Ct);

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await CodeAsync(response)).ShouldBe("validation_failed");
    }
}
