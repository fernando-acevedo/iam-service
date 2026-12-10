using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Iam.Domain.Constants;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Shouldly;

namespace Iam.IntegrationTests;

[Collection("db")]
public class LoginDbTests(SqlServerApiFactory factory)
{
    private readonly AuthApi _api = new(factory);

    [DbFact]
    public async Task Login_Success_ReturnsWellFormedToken()
    {
        var user = await _api.CreateUserAsync(roles: [SystemRoles.InventoryManager, SystemRoles.InventoryViewer]);

        var before = DateTimeOffset.UtcNow;
        var response = await _api.LoginAsync(user.Email!, AuthApi.StrongPassword, KnownApplications.Inventory);

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.Current.CancellationToken);
        body.GetProperty("tokenType").GetString().ShouldBe("Bearer");
        body.GetProperty("refreshToken").GetString().ShouldNotBeNullOrEmpty();
        body.GetProperty("refreshTokenExpiresAt").GetDateTimeOffset().ShouldBeGreaterThan(DateTimeOffset.UtcNow);
        var jwt = new JsonWebToken(body.GetProperty("accessToken").GetString()!);

        jwt.Issuer.ShouldBe("http://localhost");
        jwt.Audiences.ShouldBe(["inventory-api"]);
        jwt.Subject.ShouldBe(user.Id.ToString());
        jwt.GetClaim("email").Value.ShouldBe(user.Email);
        jwt.GetClaim("name").Value.ShouldBe("Test User");
        jwt.GetPayloadValue<string[]>("role").OrderBy(r => r).ShouldBe([SystemRoles.InventoryManager, SystemRoles.InventoryViewer]);
        jwt.Typ.ShouldBe("at+jwt");
        jwt.Alg.ShouldBe("RS256");
        jwt.Kid.ShouldBe("test-key");
        var jwks = await _api.Client.GetFromJsonAsync<JsonElement>("/.well-known/jwks.json", TestContext.Current.CancellationToken);
        jwks.GetProperty("keys").EnumerateArray().Select(k => k.GetProperty("kid").GetString()).ShouldContain(jwt.Kid);
        var expectedExp = before.AddMinutes(15);
        new DateTimeOffset(jwt.ValidTo).ShouldBe(expectedExp, TimeSpan.FromSeconds(30));
        body.GetProperty("accessTokenExpiresAt").GetDateTimeOffset().ShouldBe(expectedExp, TimeSpan.FromSeconds(30));
    }

    [DbFact]
    public async Task Login_WrongPassword_Returns401()
    {
        var user = await _api.CreateUserAsync();

        var response = await _api.LoginAsync(user.Email!, "Wrong-password-1");

        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Problem(response)).GetProperty("code").GetString().ShouldBe("invalid_credentials");
    }

    [DbFact]
    public async Task Login_UnknownUser_ReturnsSameBodyAsWrongPassword()
    {
        var user = await _api.CreateUserAsync();
        var wrong = await _api.LoginAsync(user.Email!, "Wrong-password-1");
        var unknown = await _api.LoginAsync(AuthApi.UniqueEmail("ghost"), "Wrong-password-1");

        unknown.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        Normalize(await Problem(unknown)).ShouldBe(Normalize(await Problem(wrong)));
    }

    [DbFact]
    public async Task Login_InactiveUser_Returns401()
    {
        var user = await _api.CreateUserAsync(isActive: false);

        (await _api.LoginAsync(user.Email!, AuthApi.StrongPassword)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [DbFact]
    public async Task Login_FiveFailures_LocksOut_EvenWithCorrectPassword()
    {
        var user = await _api.CreateUserAsync();
        for (var i = 0; i < 5; i++)
        {
            (await _api.LoginAsync(user.Email!, "Wrong-password-1")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        }

        (await _api.LoginAsync(user.Email!, AuthApi.StrongPassword)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [DbFact]
    public async Task Login_InactiveUser_ReturnsSameBodyAsWrongPassword()
    {
        var active = await _api.CreateUserAsync();
        var inactive = await _api.CreateUserAsync(isActive: false);
        var wrong = await _api.LoginAsync(active.Email!, "Wrong-password-1");
        var response = await _api.LoginAsync(inactive.Email!, AuthApi.StrongPassword);

        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        Normalize(await Problem(response)).ShouldBe(Normalize(await Problem(wrong)));
    }

    [DbFact]
    public async Task Login_SuccessAfterTwoFailures_ResetsAccessFailedCount()
    {
        var user = await _api.CreateUserAsync();
        for (var i = 0; i < 2; i++)
        {
            (await _api.LoginAsync(user.Email!, "Wrong-password-1")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        }

        (await _api.GetUserAsync(user.Email!)).AccessFailedCount.ShouldBe(2);
        (await _api.LoginAsync(user.Email!, AuthApi.StrongPassword)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await _api.GetUserAsync(user.Email!)).AccessFailedCount.ShouldBe(0);
    }

    [DbFact]
    public async Task Login_UnknownOrInactiveClient_ReturnsSameBodyAsWrongPassword()
    {
        var user = await _api.CreateUserAsync();
        var wrong = await _api.LoginAsync(user.Email!, "Wrong-password-1");
        var unknownApp = await _api.LoginAsync(user.Email!, AuthApi.StrongPassword, "no-such-client");
        var inactiveApp = await _api.CreateAppAsync();
        await _api.DeactivateAppAsync(inactiveApp.ClientId);
        var inactive = await _api.LoginAsync(user.Email!, AuthApi.StrongPassword, inactiveApp.ClientId);

        var expected = Normalize(await Problem(wrong));
        foreach (var r in new[] { unknownApp, inactive })
        {
            r.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            Normalize(await Problem(r)).ShouldBe(expected);
        }
    }

    [DbFact]
    public async Task Login_ParallelFailures_LockAccount()
    {
        var user = await _api.CreateUserAsync();

        var responses = await Task.WhenAll(Enumerable.Range(0, 10)
            .Select(_ => _api.LoginAsync(user.Email!, "Wrong-password-1")));

        responses.ShouldAllBe(r => r.StatusCode == HttpStatusCode.Unauthorized);
        var stored = await _api.GetUserAsync(user.Email!);
        stored.LockoutEnd.ShouldNotBeNull();
        stored.LockoutEnd.Value.ShouldBeGreaterThan(DateTimeOffset.UtcNow);
        (await _api.LoginAsync(user.Email!, AuthApi.StrongPassword)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [DbFact]
    public async Task Login_UpdatesLastLoginAt()
    {
        var user = await _api.CreateUserAsync();
        (await _api.GetUserAsync(user.Email!)).LastLoginAt.ShouldBeNull();

        var before = DateTimeOffset.UtcNow;
        await _api.GetTokenAsync(user.Email!, AuthApi.StrongPassword);

        var last = (await _api.GetUserAsync(user.Email!)).LastLoginAt;
        last.ShouldNotBeNull();
        last.Value.ShouldBe(before, TimeSpan.FromSeconds(30));
    }

    [DbFact]
    public async Task Login_ExternalValidation_WithOnlyPublicJwks_Succeeds()
    {
        var user = await _api.CreateUserAsync();
        var token = await _api.GetTokenAsync(user.Email!, AuthApi.StrongPassword, KnownApplications.Inventory);

        // Simula al sistema de inventario: solo conoce el JWKS público.
        var jwksJson = await _api.Client.GetStringAsync("/.well-known/jwks.json", TestContext.Current.CancellationToken);
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = "http://localhost",
            ValidAudience = "inventory-api",
            IssuerSigningKeys = new JsonWebKeySet(jwksJson).GetSigningKeys(),
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            ValidTypes = ["at+jwt"],
        });

        result.IsValid.ShouldBeTrue(result.Exception?.Message);
    }

    private static async Task<JsonElement> Problem(HttpResponseMessage r) =>
        await r.Content.ReadFromJsonAsync<JsonElement>(TestContext.Current.CancellationToken);

    private static string Normalize(JsonElement problem) =>
        string.Join("|", problem.EnumerateObject().Where(p => p.Name != "traceId").Select(p => $"{p.Name}={p.Value}"));
}
