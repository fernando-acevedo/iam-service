using System.Security.Cryptography;
using Iam.Application.Abstractions;
using Iam.Application.Options;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace Iam.Infrastructure.Security;

public sealed class SigningKeyProvider : ISigningKeyProvider, IDisposable
{
    public const int MinKeySizeBits = 2048;

    private readonly List<RSA> _rsas = [];
    private readonly SigningCredentials _signing;
    private readonly RsaSecurityKey[] _publicKeys;

    public SigningKeyProvider(IOptions<JwtOptions> options)
    {
        var keys = options.Value.SigningKeys;
        var errors = SigningKeyOptionsValidator.Validate(keys);
        if (errors.Count > 0)
        {
            throw new InvalidOperationException(string.Join(" ", errors));
        }

        var publics = new List<RsaSecurityKey>();
        SigningCredentials? signing = null;
        foreach (var k in keys)
        {
            var rsa = RSA.Create();
            _rsas.Add(rsa);
            rsa.ImportFromPem(k.PrivateKeyPem);
            // Parámetros públicos únicamente: el JWKS y la validación nunca ven material privado.
            var pub = RSA.Create();
            _rsas.Add(pub);
            pub.ImportParameters(rsa.ExportParameters(false));
            publics.Add(new RsaSecurityKey(pub) { KeyId = k.Kid });
            if (k.Active)
            {
                signing = new SigningCredentials(new RsaSecurityKey(rsa) { KeyId = k.Kid }, SecurityAlgorithms.RsaSha256)
                {
                    CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = true },
                };
            }
        }

        _signing = signing!;
        _publicKeys = [.. publics];
    }

    public SigningCredentials GetSigningKey() => _signing;

    public IReadOnlyCollection<RsaSecurityKey> GetPublicKeys() => _publicKeys;

    public void Dispose()
    {
        foreach (var rsa in _rsas)
        {
            rsa.Dispose();
        }
    }
}

/// <summary>Valida la configuración de claves al arrancar (ValidateOnStart) con mensajes claros.</summary>
public sealed class SigningKeyOptionsValidator : IValidateOptions<JwtOptions>
{
    public ValidateOptionsResult Validate(string? name, JwtOptions options)
    {
        var errors = Validate(options.SigningKeys);
        return errors.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(errors);
    }

    internal static List<string> Validate(IReadOnlyList<SigningKeyOptions> keys)
    {
        var errors = new List<string>();
        var active = keys.Count(k => k.Active);
        if (active != 1)
        {
            errors.Add($"Jwt:SigningKeys debe tener exactamente una clave activa (Active=true); hay {active}. " +
                       "En desarrollo ejecutá `node tools/new-signing-key.mjs`.");
        }

        if (keys.Select(k => k.Kid).Distinct(StringComparer.Ordinal).Count() != keys.Count)
        {
            errors.Add("Jwt:SigningKeys contiene Kid duplicados.");
        }

        for (var i = 0; i < keys.Count; i++)
        {
            var k = keys[i];
            if (string.IsNullOrWhiteSpace(k.Kid))
            {
                errors.Add($"Jwt:SigningKeys:{i}:Kid es obligatorio.");
            }

            try
            {
                using var rsa = RSA.Create();
                rsa.ImportFromPem(k.PrivateKeyPem);
                if (rsa.KeySize < SigningKeyProvider.MinKeySizeBits)
                {
                    errors.Add($"Jwt:SigningKeys:{i} (kid '{k.Kid}') es RSA de {rsa.KeySize} bits; el mínimo es {SigningKeyProvider.MinKeySizeBits}.");
                }

                if (k.Active && !HasPrivateMaterial(rsa))
                {
                    errors.Add($"Jwt:SigningKeys:{i} (kid '{k.Kid}') es la clave activa pero no tiene material privado; se requiere un PEM privado.");
                }
            }
            catch (Exception ex) when (ex is ArgumentException or CryptographicException)
            {
                errors.Add($"Jwt:SigningKeys:{i} (kid '{k.Kid}') tiene un PrivateKeyPem RSA inválido.");
            }
        }

        return errors;
    }

    private static bool HasPrivateMaterial(RSA rsa)
    {
        try
        {
            return rsa.ExportParameters(true).D is not null;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}
