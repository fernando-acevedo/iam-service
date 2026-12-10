using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Shouldly;

namespace Iam.IntegrationTests;

[Collection("api")]
public class WellKnownTests(IamApiFactory factory)
{
    [Fact]
    public async Task Jwks_ReturnsOnlyPublicParameters()
    {
        var client = factory.CreateClient();
        var response = await client.GetAsync("/.well-known/jwks.json", TestContext.Current.CancellationToken);

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        response.Headers.CacheControl!.MaxAge.ShouldBe(TimeSpan.FromSeconds(300));
        var doc = await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.Current.CancellationToken);
        var key = doc.GetProperty("keys").EnumerateArray().Single();
        key.GetProperty("kty").GetString().ShouldBe("RSA");
        key.GetProperty("use").GetString().ShouldBe("sig");
        key.GetProperty("alg").GetString().ShouldBe("RS256");
        key.GetProperty("kid").GetString().ShouldBe("test-key");
        key.GetProperty("n").GetString().ShouldNotBeNullOrEmpty();
        key.GetProperty("e").GetString().ShouldNotBeNullOrEmpty();
        foreach (var priv in new[] { "d", "p", "q", "dp", "dq", "qi" })
        {
            key.TryGetProperty(priv, out _).ShouldBeFalse(priv);
        }
    }

    [Fact]
    public async Task OpenIdConfiguration_HasIssuerAndJwksUri()
    {
        var client = factory.CreateClient();
        var doc = await client.GetFromJsonAsync<JsonElement>("/.well-known/openid-configuration", TestContext.Current.CancellationToken);

        doc.GetProperty("issuer").GetString().ShouldBe("http://localhost");
        doc.GetProperty("jwks_uri").GetString().ShouldBe("http://localhost/.well-known/jwks.json");
        doc.GetProperty("id_token_signing_alg_values_supported")[0].GetString().ShouldBe("RS256");
    }
}
