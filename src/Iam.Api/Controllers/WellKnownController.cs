using Asp.Versioning;
using Iam.Application.Abstractions;
using Iam.Application.Options;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace Iam.Api.Controllers;

/// <summary>Descubrimiento de claves públicas (sin versión, anónimo).</summary>
[ApiController]
[ApiVersionNeutral]
[AllowAnonymous]
[ResponseCache(Duration = 300, Location = ResponseCacheLocation.Any)]
public sealed class WellKnownController(ISigningKeyProvider keys, IOptions<JwtOptions> jwt) : ControllerBase
{
    [HttpGet("/.well-known/jwks.json")]
    public ActionResult<JwksResponse> Jwks() =>
        new JwksResponse([.. keys.GetPublicKeys().Select(k =>
        {
            // Se parte de un RsaSecurityKey solo público; únicamente se copian n y e.
            var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(k);
            return new JwkResponse("RSA", "sig", SecurityAlgorithms.RsaSha256, k.KeyId, jwk.N, jwk.E);
        })]);

    [HttpGet("/.well-known/openid-configuration")]
    public ActionResult<OpenIdConfigurationResponse> OpenIdConfiguration()
    {
        var issuer = jwt.Value.Issuer;
        return new OpenIdConfigurationResponse(
            issuer,
            $"{issuer.TrimEnd('/')}/.well-known/jwks.json",
            [SecurityAlgorithms.RsaSha256],
            ["token"]);
    }
}

public sealed record JwkResponse(string Kty, string Use, string Alg, string Kid, string N, string E);

public sealed record JwksResponse(IReadOnlyList<JwkResponse> Keys);

public sealed record OpenIdConfigurationResponse(
    string Issuer,
    [property: System.Text.Json.Serialization.JsonPropertyName("jwks_uri")] string JwksUri,
    [property: System.Text.Json.Serialization.JsonPropertyName("id_token_signing_alg_values_supported")] IReadOnlyList<string> IdTokenSigningAlgValuesSupported,
    [property: System.Text.Json.Serialization.JsonPropertyName("response_types_supported")] IReadOnlyList<string> ResponseTypesSupported);
