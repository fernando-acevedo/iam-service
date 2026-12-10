using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Iam.Domain.Constants;
using Microsoft.IdentityModel.Tokens;
using Shouldly;

namespace Iam.IntegrationTests;

[Collection("db")]
public class HasPermissionDbTests(SqlServerApiFactory factory)
{
    private readonly AuthApi _api = new(factory);

    private async Task<HttpResponseMessage> GetAsync(string path, string? token)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, path);
        if (token is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        return await _api.Client.SendAsync(request, TestContext.Current.CancellationToken);
    }

    private static async Task AssertProblem(HttpResponseMessage response, HttpStatusCode status, string code)
    {
        response.StatusCode.ShouldBe(status);
        response.Content.Headers.ContentType!.MediaType.ShouldBe("application/problem+json");
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        var json = JsonDocument.Parse(body).RootElement;
        json.GetProperty("code").GetString().ShouldBe(code);
        body.ShouldNotContain("iam.users");
    }

    private Task<string> AdminToken() =>
        _api.GetTokenAsync(SqlServerApiFactory.AdminEmail, SqlServerApiFactory.AdminPassword, "iam");

    [DbFact]
    public async Task Admin_WithPermission_Gets200()
    {
        var token = await AdminToken();
        (await GetAsync("/__test/perm/single", token)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await GetAsync("/__test/perm/both", token)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await GetAsync("/__test/perm/authenticated", token)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [DbFact]
    public async Task User_WithoutPermission_Gets403Problem()
    {
        var user = await _api.CreateUserAsync(roles: SystemRoles.InventoryViewer);
        var token = await _api.GetTokenAsync(user.Email!, AuthApi.StrongPassword, "iam");

        await AssertProblem(await GetAsync("/__test/perm/single", token), HttpStatusCode.Forbidden, "forbidden");
        (await GetAsync("/__test/perm/authenticated", token)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [DbFact]
    public async Task And_MissingOne_Gets403()
    {
        var user = await _api.CreateUserAsync();
        var token = ForgeToken(user, Permissions.Iam.UsersRead);

        (await GetAsync("/__test/perm/single", token)).StatusCode.ShouldBe(HttpStatusCode.OK);
        await AssertProblem(await GetAsync("/__test/perm/both", token), HttpStatusCode.Forbidden, "forbidden");
    }

    [DbFact]
    public async Task NoToken_Gets401Problem()
    {
        await AssertProblem(await GetAsync("/__test/perm/single", null), HttpStatusCode.Unauthorized, "unauthorized");
        await AssertProblem(await GetAsync("/__test/perm/authenticated", null), HttpStatusCode.Unauthorized, "unauthorized");
    }

    [DbFact]
    public async Task InventoryToken_WrongAudience_Gets401()
    {
        var token = await _api.GetTokenAsync(SqlServerApiFactory.AdminEmail, SqlServerApiFactory.AdminPassword, "inventory");

        await AssertProblem(await GetAsync("/__test/perm/single", token), HttpStatusCode.Unauthorized, "unauthorized");
    }

    /// <summary>Token firmado con la clave del host con un conjunto exacto de permisos (audiencia iam).</summary>
    private string ForgeToken(Iam.Domain.Entities.User user, params string[] perms)
    {
        using var rsa = System.Security.Cryptography.RSA.Create();
        rsa.ImportFromPem(factory.SigningKeyPem);
        var handler = new Microsoft.IdentityModel.JsonWebTokens.JsonWebTokenHandler();
        var claims = new Dictionary<string, object> { ["sub"] = user.Id.ToString(), ["perm"] = perms, ["sst"] = Iam.Application.Users.SecurityStampClaim.For(user.SecurityStamp) };
        return handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = "http://localhost",
            Audience = KnownApplications.IamAudience,
            Claims = claims,
            Expires = DateTime.UtcNow.AddMinutes(5),
            TokenType = "at+jwt",
            SigningCredentials = new SigningCredentials(
                new RsaSecurityKey(rsa) { KeyId = "test-key", CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false } },
                SecurityAlgorithms.RsaSha256),
        });
    }
}
