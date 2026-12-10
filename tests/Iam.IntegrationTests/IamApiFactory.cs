using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Iam.IntegrationTests;

/// <summary>
/// Host de pruebas compartido (se registra como assembly fixture: un solo host para todos los tests).
/// </summary>
public class IamApiFactory : WebApplicationFactory<Program>
{
    /// <summary>Clave privada de firma (PEM) del host de pruebas; permite forjar tokens propios en los tests.</summary>
    public string SigningKeyPem { get; } = NewPrivateKeyPem();

    private readonly Dictionary<string, string?> _overrides;

    public IamApiFactory() => _overrides = BuildDefaults();

    private Dictionary<string, string?> BuildDefaults() => new()
    {
        ["ConnectionStrings:IamDb"] = string.Empty,
        ["Database:MigrateOnStartup"] = "false",
        ["RefreshTokens:CleanupEnabled"] = "false",
        ["OpenApi:Enabled"] = "true",
        // Jwt ya tiene valores válidos en appsettings.json; se fijan aquí para que el test no dependa de ellos.
        ["Jwt:Issuer"] = "http://localhost",
        // Rate limiting relajado para que los tests no choquen con el límite.
        ["RateLimiting:Auth:PermitLimit"] = "10000",
        ["Jwt:AccessTokenMinutes"] = "15",
        ["Jwt:RefreshTokenDays"] = "14",
        ["Jwt:RefreshTokenAbsoluteDays"] = "30",
        // Clave de firma RSA efímera generada en memoria (nunca se versiona ninguna clave).
        ["Jwt:SigningKeys:0:Kid"] = "test-key",
        ["Jwt:SigningKeys:0:PrivateKeyPem"] = SigningKeyPem,
        ["Jwt:SigningKeys:0:Active"] = "true",
        // Silencia Serilog (solo Fatal).
        ["Serilog:MinimumLevel:Default"] = "Fatal",
        ["Serilog:MinimumLevel:Override:Microsoft"] = "Fatal",
        ["Serilog:MinimumLevel:Override:System"] = "Fatal",
    };

    private static string NewPrivateKeyPem()
    {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        return rsa.ExportPkcs8PrivateKeyPem();
    }

    /// <summary>Permite a un test derivado (o a una subclase) sobreescribir configuración antes de crear el host.</summary>
    public IamApiFactory WithSetting(string key, string? value)
    {
        _overrides[key] = value;
        return this;
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(_overrides));
        builder.ConfigureServices(services =>
            // Controller solo de tests (vive en este ensamblado), para probar el manejo de excepciones.
            services.AddControllers().AddApplicationPart(typeof(IamApiFactory).Assembly)); // incluye ThrowingTestController y PermissionTestController
    }
}
