using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Iam.Domain.Constants;
using Shouldly;

namespace Iam.IntegrationTests;

/// <summary>El access token deja de valer en la API del IAM apenas se desactiva/bloquea al usuario (sin esperar su expiración).</summary>
[Collection("db")]
public class SessionDbTests(SqlServerApiFactory factory)
{
    private readonly AuthApi _api = new(factory);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private async Task<HttpClient> AdminClientAsync() =>
        _api.AuthenticatedClient(await _api.GetTokenAsync(SqlServerApiFactory.AdminEmail, SqlServerApiFactory.AdminPassword, "iam"));

    private static async Task AssertSessionRevokedAsync(HttpResponseMessage response)
    {
        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(Ct);
        body.GetProperty("code").GetString().ShouldBe("session_revoked");
    }

    [DbFact]
    public async Task DeactivatedUser_ExistingToken_Gets401Immediately()
    {
        var user = await _api.CreateUserAsync(roles: SystemRoles.InventoryViewer);
        var token = await _api.GetTokenAsync(user.Email!, AuthApi.StrongPassword, "iam");
        (await _api.MeAsync(token)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await _api.MeAsync(token)).StatusCode.ShouldBe(HttpStatusCode.OK); // segunda llamada: desde la caché

        var admin = await AdminClientAsync();
        (await admin.DeleteAsync($"/api/v1/users/{user.Id}", Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        await AssertSessionRevokedAsync(await _api.MeAsync(token));
    }

    [DbFact]
    public async Task LockedUser_ExistingToken_Gets401_AndNewLoginWorksAfterUnlock()
    {
        var user = await _api.CreateUserAsync();
        var token = await _api.GetTokenAsync(user.Email!, AuthApi.StrongPassword, "iam");
        (await _api.MeAsync(token)).StatusCode.ShouldBe(HttpStatusCode.OK);

        var admin = await AdminClientAsync();
        (await admin.PostAsJsonAsync($"/api/v1/users/{user.Id}/lock", new { }, Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        await AssertSessionRevokedAsync(await _api.MeAsync(token));

        (await admin.PostAsync($"/api/v1/users/{user.Id}/unlock", null, Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        // El bloqueo rota el SecurityStamp: el token anterior no se recupera al desbloquear; hay que volver a iniciar sesión.
        await AssertSessionRevokedAsync(await _api.MeAsync(token));
        var fresh = await _api.GetTokenAsync(user.Email!, AuthApi.StrongPassword, "iam");
        (await _api.MeAsync(fresh)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [DbFact]
    public async Task TokenOfUnknownUser_Gets401()
    {
        var user = await _api.CreateUserAsync();
        var token = await _api.GetTokenAsync(user.Email!, AuthApi.StrongPassword, "iam");
        var admin = await AdminClientAsync();
        (await admin.DeleteAsync($"/api/v1/users/{user.Id}", Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        (await _api.MeAsync(token)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }
}
