using Iam.Api.Extensions;
using Iam.Infrastructure;
using Iam.Infrastructure.Persistence;
using Iam.Api.Options;
using Microsoft.Extensions.Options;
using Serilog;

Log.Logger = new LoggerConfiguration().WriteTo.Console().CreateBootstrapLogger();

try
{
    var builder = WebApplication.CreateBuilder(args);

    builder.Host.UseSerilog((context, services, configuration) => configuration
        .ReadFrom.Configuration(context.Configuration)
        .ReadFrom.Services(services)
        .Enrich.FromLogContext()
        .Enrich.With<Iam.Api.Logging.TraceIdEnricher>());

    builder.Services.AddIamControllers();
    builder.Services.AddIamUseCases();
    builder.Services.AddIamRateLimiting();
    builder.Services.AddIamOptions(builder.Configuration);
    builder.Services.AddInfrastructure(builder.Configuration);
    builder.Services.AddIamAuthentication();
    builder.Services.AddIamForwardedHeaders(builder.Configuration);
    builder.Services.AddIamProblemDetails();
    builder.Services.AddIamVersioning();
    builder.Services.AddIamOpenApi();
    builder.Services.AddIamHealthChecks();

    var app = builder.Build();
    app.UseIamPipeline();
    app.MapIamEndpoints();
    if (app.Services.GetRequiredService<IOptions<DatabaseOptions>>().Value.MigrateOnStartup)
    {
        await DatabaseInitializer.InitializeAsync(app.Services);
    }

    app.Run();
}
catch (Exception ex) when (ex is not HostAbortedException)
{
    Log.Fatal(ex, "Host terminated unexpectedly");
    throw;
}
finally
{
    Log.CloseAndFlush();
}

public partial class Program;
