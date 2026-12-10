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
    private readonly Dictionary<string, string?> _overrides = new()
    {
        // TODO(fase 1): reemplazar por la connection string de un contenedor Testcontainers SQL Server.
        ["ConnectionStrings:IamDb"] = string.Empty,
        ["Database:MigrateOnStartup"] = "false",
        ["OpenApi:Enabled"] = "true",
        // Jwt ya tiene valores válidos en appsettings.json; se fijan aquí para que el test no dependa de ellos.
        ["Jwt:Issuer"] = "iam-service-tests",
        ["Jwt:AccessTokenMinutes"] = "15",
        ["Jwt:RefreshTokenDays"] = "14",
        ["Jwt:RefreshTokenAbsoluteDays"] = "30",
        // Silencia Serilog (solo Fatal).
        ["Serilog:MinimumLevel:Default"] = "Fatal",
        ["Serilog:MinimumLevel:Override:Microsoft"] = "Fatal",
        ["Serilog:MinimumLevel:Override:System"] = "Fatal",
    };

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
            services.AddControllers().AddApplicationPart(typeof(IamApiFactory).Assembly));
    }
}
