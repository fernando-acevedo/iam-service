using Iam.Application.Options;
using Iam.Infrastructure.Security;
using Microsoft.Extensions.Options;
using Shouldly;

namespace Iam.UnitTests;

public class SigningKeyProviderTests
{
    private static SigningKeyProvider Create(params SigningKeyOptions[] keys) =>
        new(Microsoft.Extensions.Options.Options.Create(new JwtOptions { Issuer = "iam", SigningKeys = [.. keys] }));

    [Fact]
    public void OneActiveAndOneInactive_SignsWithActiveAndPublishesBoth()
    {
        using var provider = Create(TestKeys.Key("old", false), TestKeys.Key("new", true));

        provider.GetSigningKey().Key.KeyId.ShouldBe("new");
        provider.GetSigningKey().Algorithm.ShouldBe("RS256");
        provider.GetPublicKeys().Select(k => k.KeyId).ShouldBe(["old", "new"], ignoreOrder: true);
        foreach (var k in provider.GetPublicKeys())
        {
            Should.Throw<System.Security.Cryptography.CryptographicException>(() => k.Rsa!.ExportParameters(true));
        }
    }

    [Fact]
    public void NoKeys_Fails() =>
        Should.Throw<InvalidOperationException>(() => Create()).Message.ShouldContain("exactamente una clave activa");

    [Fact]
    public void TwoActive_Fails() =>
        Should.Throw<InvalidOperationException>(() => Create(TestKeys.Key("a", true), TestKeys.Key("b", true)))
            .Message.ShouldContain("exactamente una clave activa");

    [Fact]
    public void InvalidPem_Fails() =>
        Should.Throw<InvalidOperationException>(() =>
                Create(new SigningKeyOptions { Kid = "a", Active = true, PrivateKeyPem = "no-es-pem" }))
            .Message.ShouldContain("inválido");

    [Fact]
    public void Key1024Bits_Fails() =>
        Should.Throw<InvalidOperationException>(() => Create(TestKeys.Key("a", true, bits: 1024)))
            .Message.ShouldContain("1024");

    [Fact]
    public void Validator_ReportsErrors_ForOptionsValidation()
    {
        var result = new SigningKeyOptionsValidator().Validate(null, new JwtOptions { Issuer = "iam" });
        result.Failed.ShouldBeTrue();
    }
}
