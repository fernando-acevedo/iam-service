using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Iam.Domain.Constants;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Iam.IntegrationTests;

[Collection("db")]
public class RegisterDbTests(SqlServerApiFactory factory)
{
    private readonly AuthApi _api = new(factory);

    [DbFact]
    public async Task Register_OnSelfRegistrationApp_Returns201_AndUserCanLogin()
    {
        var app = await _api.CreateAppAsync();
        var email = AuthApi.UniqueEmail();

        var response = await _api.RegisterAsync(email, AuthApi.StrongPassword, app.ClientId);

        response.StatusCode.ShouldBe(HttpStatusCode.Created);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.Current.CancellationToken);
        body.GetProperty("userId").GetGuid().ShouldNotBe(Guid.Empty);
        (await _api.LoginAsync(email, AuthApi.StrongPassword, app.ClientId)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [DbFact]
    public async Task Register_AssignsDefaultRole()
    {
        var app = await _api.CreateAppAsync(defaultRole: SystemRoles.InventoryViewer);
        var email = AuthApi.UniqueEmail();

        (await _api.RegisterAsync(email, AuthApi.StrongPassword, app.ClientId)).StatusCode.ShouldBe(HttpStatusCode.Created);

        await using var scope = factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<Iam.Domain.Entities.User>>();
        var user = await users.FindByEmailAsync(email);
        (await users.GetRolesAsync(user!)).ShouldBe([SystemRoles.InventoryViewer]);
    }

    [DbFact]
    public async Task Register_DuplicateEmail_Returns409()
    {
        var app = await _api.CreateAppAsync();
        var email = AuthApi.UniqueEmail();
        (await _api.RegisterAsync(email, AuthApi.StrongPassword, app.ClientId)).StatusCode.ShouldBe(HttpStatusCode.Created);

        var response = await _api.RegisterAsync(email, AuthApi.StrongPassword, app.ClientId);

        response.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await Code(response)).ShouldBe("email_already_registered");
    }

    [DbFact]
    public async Task Register_ShortPassword_Returns400WithErrors()
    {
        var app = await _api.CreateAppAsync();

        var response = await _api.RegisterAsync(AuthApi.UniqueEmail(), "short", app.ClientId);

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.Current.CancellationToken);
        body.GetProperty("errors").GetProperty("password").GetArrayLength().ShouldBeGreaterThan(0);
    }

    [DbFact]
    public async Task Register_AppWithoutSelfRegistration_Returns403()
    {
        var app = await _api.CreateAppAsync(allowSelfRegistration: false);

        var response = await _api.RegisterAsync(AuthApi.UniqueEmail(), AuthApi.StrongPassword, app.ClientId);

        response.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await Code(response)).ShouldBe("registration_disabled");
    }

    [DbFact]
    public async Task Register_UnknownClientId_Returns403()
    {
        var response = await _api.RegisterAsync(AuthApi.UniqueEmail(), AuthApi.StrongPassword, "no-such-app");

        response.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
    }

    private static async Task<string?> Code(HttpResponseMessage response) =>
        (await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.Current.CancellationToken)).GetProperty("code").GetString();
}
