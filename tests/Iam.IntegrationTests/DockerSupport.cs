namespace Iam.IntegrationTests;

internal static class DockerSupport
{
    public static bool InCi => !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CI"));

    public static bool Available { get; } = Detect();

    /// <summary>En CI siempre se intenta (si no hay Docker, falla); localmente solo si Docker está disponible.</summary>
    public static bool ShouldRun => InCi || Available;

    private static bool Detect()
    {
        if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("DOCKER_HOST")))
        {
            return true;
        }

        return OperatingSystem.IsWindows()
            ? File.Exists(@"\\.\pipe\docker_engine") || Directory.GetFiles(@"\\.\pipe\", "docker_engine").Length > 0
            : File.Exists("/var/run/docker.sock");
    }
}

/// <summary>[Fact] que requiere Docker: se salta localmente sin Docker, pero no en CI (allí falla al levantar el contenedor).</summary>
public sealed class DbFactAttribute : FactAttribute
{
    public DbFactAttribute([System.Runtime.CompilerServices.CallerFilePath] string? sourceFilePath = null, [System.Runtime.CompilerServices.CallerLineNumber] int sourceLineNumber = -1)
        : base(sourceFilePath, sourceLineNumber)
    {
        if (!DockerSupport.ShouldRun)
        {
            Skip = "Docker no disponible: tests de integración con SQL Server saltados (definí CI=true para que fallen).";
        }
    }
}

/// <summary>[Theory] que requiere Docker (mismo criterio que <see cref="DbFactAttribute"/>).</summary>
public sealed class DbTheoryAttribute : TheoryAttribute
{
    public DbTheoryAttribute([System.Runtime.CompilerServices.CallerFilePath] string? sourceFilePath = null, [System.Runtime.CompilerServices.CallerLineNumber] int sourceLineNumber = -1)
        : base(sourceFilePath, sourceLineNumber)
    {
        if (!DockerSupport.ShouldRun)
        {
            Skip = "Docker no disponible: tests de integración con SQL Server saltados (definí CI=true para que fallen).";
        }
    }
}
