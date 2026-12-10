using Iam.Api.Extensions;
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

    builder.Services.AddControllers();
    builder.Services.AddIamOptions(builder.Configuration);
    builder.Services.AddIamForwardedHeaders();
    builder.Services.AddIamProblemDetails();
    builder.Services.AddIamVersioning();
    builder.Services.AddIamOpenApi();
    builder.Services.AddIamHealthChecks();

    var app = builder.Build();
    app.UseIamPipeline();
    app.MapIamEndpoints();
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
