using Iam.Api.Security;
using Iam.Application.Abstractions;
using Iam.Authorization;
using Iam.Application.Options;
using Iam.Domain.Constants;
using Iam.Infrastructure.Security;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace Iam.Api.Extensions;

public static class AuthenticationExtensions
{
    /// <summary>Dogfooding: la API valida sus propios tokens (RS256) con las claves de <see cref="ISigningKeyProvider"/>.</summary>
    public static IServiceCollection AddIamAuthentication(this IServiceCollection services)
    {
        services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer();
        // Política global: todo requiere usuario autenticado salvo [AllowAnonymous] / .AllowAnonymous() explícito.
        services.AddAuthorizationBuilder()
            .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
        services.AddPermissionAuthorization();
        services.AddProblemDetailsAuthorizationResults();
        services.AddMemoryCache();
        services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
            .Configure<ISigningKeyProvider, IOptions<JwtOptions>>((options, keys, jwt) =>
            {
                options.MapInboundClaims = false;
                options.Events = new JwtBearerEvents { OnTokenValidated = SessionValidator.ValidateAsync };
                options.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidIssuer = jwt.Value.Issuer,
                    ValidateAudience = true,
                    ValidAudience = KnownApplications.IamAudience,
                    ValidateLifetime = true,
                    ValidateIssuerSigningKey = true,
                    RequireSignedTokens = true,
                    IssuerSigningKeys = keys.GetPublicKeys(),
                    ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                    ValidTypes = [AccessTokenIssuer.TokenType],
                    ClockSkew = TimeSpan.FromSeconds(30),
                    NameClaimType = "name",
                    RoleClaimType = "role",
                };
            });
        return services;
    }
}
