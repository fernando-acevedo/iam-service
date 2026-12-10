using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Iam.Domain.Constants;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Shouldly;

namespace Iam.IntegrationTests;

[Collection("db")]
public class MeDbTests(SqlServerApiFactory factory)
{
    private readonly AuthApi _api = new(factory);

    [DbFact]
    public async Task Me_WithIamToken_ReturnsUserAndRoles()
    {
        var user = await _api.CreateUserAsync(roles: SystemRoles.InventoryViewer);
        var token = await _api.GetTokenAsync(user.Email!, AuthApi.StrongPassword, KnownApplications.Iam);

        var response = await _api.AuthenticatedClient(token).GetAsync("/api/v1/auth/me", TestContext.Current.CancellationToken);

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.Current.CancellationToken);
        body.GetProperty("id").GetGuid().ShouldBe(user.Id);
        body.GetProperty("email").GetString().ShouldBe(user.Email);
        body.GetProperty("roles").EnumerateArray().Select(r => r.GetString()).ShouldBe([SystemRoles.InventoryViewer]);
    }

    [DbFact]
    public async Task Me_WithoutToken_Returns401() =>
        (await _api.MeAsync(null)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

    [DbFact]
    public async Task Me_WithInventoryAudienceToken_Returns401()
    {
        var user = await _api.CreateUserAsync();
        var token = await _api.GetTokenAsync(user.Email!, AuthApi.StrongPassword, KnownApplications.Inventory);

        (await _api.MeAsync(token)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [DbFact]
    public async Task Me_WithExpiredToken_Returns401()
    {
        var user = await _api.CreateUserAsync();
        var now = DateTime.UtcNow;
        var token = Forge(factory.SigningKeyPem, "test-key", SecurityAlgorithms.RsaSha256, user.Id, now.AddHours(-2), now.AddHours(-1));

        (await _api.MeAsync(token)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [DbFact]
    public async Task Me_WithValidForgedToken_Returns200_ControlCase()
    {
        // Control: el token forjado con la clave real es aceptado, así que los rechazos de abajo se deben a lo que cambia.
        var user = await _api.CreateUserAsync();
        var now = DateTime.UtcNow;
        var token = Forge(factory.SigningKeyPem, "test-key", SecurityAlgorithms.RsaSha256, user.Id, now, now.AddMinutes(5),
            Iam.Application.Users.SecurityStampClaim.For(user.SecurityStamp));

        (await _api.MeAsync(token)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [DbFact]
    public async Task Me_WithTokenWithoutSstClaim_Returns401()
    {
        var user = await _api.CreateUserAsync();
        var now = DateTime.UtcNow;
        var token = Forge(factory.SigningKeyPem, "test-key", SecurityAlgorithms.RsaSha256, user.Id, now, now.AddMinutes(5));

        (await _api.MeAsync(token)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [DbFact]
    public async Task Me_WithTokenSignedByOtherKey_Returns401()
    {
        var user = await _api.CreateUserAsync();
        using var other = RSA.Create(2048);
        var now = DateTime.UtcNow;
        var token = Forge(other.ExportPkcs8PrivateKeyPem(), "test-key", SecurityAlgorithms.RsaSha256, user.Id, now, now.AddMinutes(5));

        (await _api.MeAsync(token)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    // Ataque real de confusión de algoritmos: HS256 firmado con la clave pública RSA como secreto HMAC.
    [DbFact]
    public Task Me_WithHs256SignedWithPublicKeyPem_Returns401() =>
        AssertHs256ConfusionRejectedAsync(rsa => System.Text.Encoding.UTF8.GetBytes(rsa.ExportSubjectPublicKeyInfoPem()));

    [DbFact]
    public Task Me_WithHs256SignedWithModulus_Returns401() =>
        AssertHs256ConfusionRejectedAsync(rsa => rsa.ExportParameters(false).Modulus!);

    private async Task AssertHs256ConfusionRejectedAsync(Func<RSA, byte[]> secret)
    {
        var user = await _api.CreateUserAsync();
        using var rsa = RSA.Create();
        rsa.ImportFromPem(factory.SigningKeyPem);
        var now = DateTime.UtcNow;
        var key = new SymmetricSecurityKey(secret(rsa)) { KeyId = "test-key" };
        var token = new JsonWebTokenHandler().CreateToken(Descriptor(user.Id, now, now.AddMinutes(5),
            new SigningCredentials(key, SecurityAlgorithms.HmacSha256)));

        (await _api.MeAsync(token)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [DbFact]
    public async Task Me_WithAlgNoneToken_Returns401()
    {
        var user = await _api.CreateUserAsync();
        var now = DateTime.UtcNow;
        var token = new JsonWebTokenHandler().CreateToken(Descriptor(user.Id, now, now.AddMinutes(5), null));

        (await _api.MeAsync(token)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    private static SecurityTokenDescriptor Descriptor(Guid sub, DateTime now, DateTime exp, SigningCredentials? creds, string? sst = null) => new()
    {
        Issuer = "http://localhost",
        Audience = KnownApplications.IamAudience,
        IssuedAt = now,
        NotBefore = now.AddHours(-3) < exp ? now.AddHours(-3) : now,
        Expires = exp,
        Claims = Claims(sub, sst),
        SigningCredentials = creds,
        TokenType = "at+jwt",
    };

    private static Dictionary<string, object> Claims(Guid sub, string? sst)
    {
        var claims = new Dictionary<string, object> { ["sub"] = sub.ToString(), ["name"] = "Test User" };
        if (sst is not null)
        {
            claims["sst"] = sst;
        }

        return claims;
    }

    private static string Forge(string pem, string kid, string alg, Guid sub, DateTime now, DateTime exp, string? sst = null)
    {
        var rsa = RSA.Create();
        rsa.ImportFromPem(pem);
        var creds = new SigningCredentials(new RsaSecurityKey(rsa) { KeyId = kid }, alg);
        return new JsonWebTokenHandler().CreateToken(Descriptor(sub, now, exp, creds, sst));
    }
}
