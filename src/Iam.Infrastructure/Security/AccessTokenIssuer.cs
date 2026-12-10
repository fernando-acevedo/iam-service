using System.Security.Claims;
using Iam.Application.Abstractions;
using Iam.Application.Options;
using Iam.Domain.Entities;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Iam.Infrastructure.Security;

public sealed class AccessTokenIssuer(
    ISigningKeyProvider keys,
    IOptions<JwtOptions> options,
    TimeProvider time) : IAccessTokenIssuer
{
    public const string TokenType = "at+jwt";

    private static readonly JsonWebTokenHandler Handler = new() { SetDefaultTimesOnTokenCreation = false };

    public AccessToken Issue(User user, IReadOnlyCollection<string> roles, ClientApplication app, IReadOnlyCollection<string> permissions)
    {
        var opts = options.Value;
        var now = time.GetUtcNow();
        var expires = now.AddMinutes(opts.AccessTokenMinutes);

        var claims = new Dictionary<string, object>
        {
            [JwtRegisteredClaimNames.Sub] = user.Id.ToString(),
            [JwtRegisteredClaimNames.Jti] = Guid.NewGuid().ToString(),
            [JwtRegisteredClaimNames.Email] = user.Email ?? string.Empty,
            ["name"] = $"{user.FirstName} {user.LastName}".Trim(),
            ["role"] = roles.ToArray(),
        };
        // Permite a la API del IAM rechazar el token apenas se rota el SecurityStamp (logout-all, cambio de contraseña, etc.).
        claims[Iam.Application.Users.SecurityStampClaim.Name] = Iam.Application.Users.SecurityStampClaim.For(user.SecurityStamp);
        if (permissions.Count > 0)
        {
            claims["perm"] = permissions.ToArray();
        }

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = opts.Issuer,
            Audience = app.Audience,
            IssuedAt = now.UtcDateTime,
            NotBefore = now.UtcDateTime,
            Expires = expires.UtcDateTime,
            Claims = claims,
            SigningCredentials = keys.GetSigningKey(),
            TokenType = TokenType,
        };

        return new AccessToken(Handler.CreateToken(descriptor), expires);
    }
}
