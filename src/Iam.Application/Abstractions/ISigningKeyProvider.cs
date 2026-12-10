using Microsoft.IdentityModel.Tokens;

namespace Iam.Application.Abstractions;

public interface ISigningKeyProvider
{
    /// <summary>Credenciales RS256 (con kid) de la clave activa.</summary>
    SigningCredentials GetSigningKey();

    /// <summary>Claves públicas (activa e inactivas) para JWKS y validación.</summary>
    IReadOnlyCollection<RsaSecurityKey> GetPublicKeys();
}
