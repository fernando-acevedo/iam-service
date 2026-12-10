using System.ComponentModel.DataAnnotations;

namespace Iam.Application.Options;

public sealed class JwtOptions
{
    public const string SectionName = "Jwt";

    /// <summary>URL base absoluta del IAM (la que los clientes configuran como Authority).</summary>
    [Required]
    [AbsoluteHttpUrl]
    public string Issuer { get; init; } = string.Empty;

    [Range(1, 1440)]
    public int AccessTokenMinutes { get; init; } = 15;

    [Range(1, 365)]
    public int RefreshTokenDays { get; init; } = 14;

    [Range(1, 365)]
    public int RefreshTokenAbsoluteDays { get; init; } = 30;

    /// <summary>Ventana (segundos) en la que reusar un refresh token recién rotado se trata como carrera legítima y no como robo.</summary>
    [Range(0, 120)]
    public int RefreshTokenReuseGraceSeconds { get; init; } = 20;

    /// <summary>Claves de firma RS256: exactamente una activa (firma); las inactivas solo se publican en el JWKS.</summary>
    public List<SigningKeyOptions> SigningKeys { get; init; } = [];
}

public sealed class SigningKeyOptions
{
    public string Kid { get; init; } = string.Empty;

    /// <summary>Clave privada RSA en PEM (PKCS#8 o PKCS#1).</summary>
    public string PrivateKeyPem { get; init; } = string.Empty;

    public bool Active { get; init; }
}
