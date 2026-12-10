using Testcontainers.MsSql;

namespace Iam.IntegrationTests;

/// <summary>
/// Host de pruebas contra SQL Server real: un único contenedor para toda la colección "db".
/// Si Docker no está disponible, los tests [DbFact] se saltan localmente y fallan si existe la variable CI.
/// </summary>
public sealed class SqlServerApiFactory : IamApiFactory, IAsyncLifetime
{
    public const string AdminEmail = "admin@test.local";
    public const string AdminPassword = "Admin-Passw0rd!2026";

    private MsSqlContainer? _container;

    public async ValueTask InitializeAsync()
    {
        if (!DockerSupport.ShouldRun)
        {
            return;
        }

        _container = new MsSqlBuilder("mcr.microsoft.com/mssql/server:2022-latest").Build();
        await _container.StartAsync();
        WithSetting("ConnectionStrings:IamDb", _container.GetConnectionString());
        WithSetting("Database:MigrateOnStartup", "true");
        WithSetting("Seed:AdminEmail", AdminEmail);
        WithSetting("Seed:AdminPassword", AdminPassword);
    }

    public override async ValueTask DisposeAsync()
    {
        await base.DisposeAsync();
        if (_container is not null)
        {
            await _container.DisposeAsync();
        }
    }
}

[CollectionDefinition("db")]
public sealed class DbCollection : ICollectionFixture<SqlServerApiFactory>;
