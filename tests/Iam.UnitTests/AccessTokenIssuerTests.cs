using Iam.Application.Options;
using Iam.Domain.Entities;
using Iam.Infrastructure.Security;
using Microsoft.Extensions.Time.Testing;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Shouldly;

namespace Iam.UnitTests;

public class AccessTokenIssuerTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);

    private readonly SigningKeyProvider _keys;
    private readonly AccessTokenIssuer _issuer;
    private readonly User _user = new() { Id = Guid.NewGuid(), Email = "ana@iam.local", FirstName = "Ana", LastName = "Pérez" };
    private readonly ClientApplication _app = new("inventory", "Inventory", "inventory-api", false, Now);

    public AccessTokenIssuerTests()
    {
        var options = Microsoft.Extensions.Options.Options.Create(new JwtOptions
        {
            Issuer = "iam-tests",
            AccessTokenMinutes = 15,
            SigningKeys = [TestKeys.Key("k1", true)],
        });
        _keys = new SigningKeyProvider(options);
        _issuer = new AccessTokenIssuer(_keys, options, new FakeTimeProvider(Now));
    }

    [Fact]
    public void Issue_ProducesExpectedClaimsAndHeader()
    {
        var result = _issuer.Issue(_user, ["Admin", "User"], _app, []);
        var jwt = new JsonWebToken(result.Token);

        jwt.Kid.ShouldBe("k1");
        jwt.Alg.ShouldBe("RS256");
        jwt.Typ.ShouldBe("at+jwt");
        jwt.Issuer.ShouldBe("iam-tests");
        jwt.Audiences.ShouldBe(["inventory-api"]);
        jwt.Subject.ShouldBe(_user.Id.ToString());
        jwt.Id.ShouldNotBeNullOrEmpty();
        jwt.GetClaim("email").Value.ShouldBe("ana@iam.local");
        jwt.GetClaim("name").Value.ShouldBe("Ana Pérez");
        jwt.GetPayloadValue<string[]>("role").ShouldBe(["Admin", "User"]);
        jwt.ValidFrom.ShouldBe(Now.UtcDateTime);
        jwt.ValidTo.ShouldBe(Now.AddMinutes(15).UtcDateTime);
        result.ExpiresAt.ShouldBe(Now.AddMinutes(15));
    }

    [Fact]
    public void Issue_IncludesPermissions()
    {
        var jwt = new JsonWebToken(_issuer.Issue(_user, [], _app, ["inventory.read", "inventory.write"]).Token);
        jwt.GetPayloadValue<string[]>("perm").ShouldBe(["inventory.read", "inventory.write"]);
    }

    [Fact]
    public void Issue_WithoutPermissions_OmitsPermClaim()
    {
        var jwt = new JsonWebToken(_issuer.Issue(_user, ["Admin"], _app, []).Token);
        jwt.TryGetPayloadValue<string[]>("perm", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task Issue_SignatureValidatesAgainstPublicKey()
    {
        var token = _issuer.Issue(_user, ["Admin"], _app, []).Token;
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = "iam-tests",
            ValidAudience = "inventory-api",
            IssuerSigningKeys = _keys.GetPublicKeys(),
            ValidAlgorithms = ["RS256"],
            ValidTypes = ["at+jwt"],
            LifetimeValidator = null,
            ValidateLifetime = false,
        });

        result.IsValid.ShouldBeTrue(result.Exception?.Message);
    }

    [Fact]
    public async Task Issue_TokenIsExpiredAfterTtl()
    {
        var token = _issuer.Issue(_user, [], _app, []).Token;
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = "iam-tests",
            ValidAudience = "inventory-api",
            IssuerSigningKeys = _keys.GetPublicKeys(),
            ClockSkew = TimeSpan.Zero,
            // Reloj fijo 16 min después de la emisión.
            LifetimeValidator = (nbf, exp, _, _) => Now.AddMinutes(16).UtcDateTime < exp,
        });

        result.IsValid.ShouldBeFalse();
    }
}
