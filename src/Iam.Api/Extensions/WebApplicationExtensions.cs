using Iam.Api.Health;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Scalar.AspNetCore;
using Serilog;

namespace Iam.Api.Extensions;

public static class WebApplicationExtensions
{
    public static WebApplication UseIamPipeline(this WebApplication app)
    {
        // Debe ir primero: restaura esquema/IP originales del cliente antes de HSTS y redirección HTTPS.
        if (app.Configuration.GetValue<bool>("ForwardedHeaders:Enabled"))
        {
            app.UseForwardedHeaders();
        }

        app.UseExceptionHandler();
        app.UseStatusCodePages();

        // Testing se excluye: no hay puerto HTTPS y HttpsRedirection loguearía "Failed to determine the https port".
        if (!app.Environment.IsDevelopment() && !app.Environment.IsEnvironment("Testing"))
        {
            app.UseHsts();
            app.UseHttpsRedirection();
        }

        app.UseSerilogRequestLogging();
        app.UseRateLimiter();
        app.UseAuthentication();
        app.UseAuthorization();
        return app;
    }

    public static WebApplication MapIamEndpoints(this WebApplication app)
    {
        app.MapControllers();

        app.MapHealthChecks("/health/live", new HealthCheckOptions
        {
            Predicate = r => r.Tags.Contains("live"),
            ResponseWriter = HealthResponseWriter.Create(detailed: false),
        }).AllowAnonymous();
        app.MapHealthChecks("/health/ready", new HealthCheckOptions
        {
            Predicate = r => r.Tags.Contains("ready"),
            ResponseWriter = HealthResponseWriter.Create(app.Environment.IsDevelopment()),
        }).AllowAnonymous();

        var exposeDocs = app.Environment.IsDevelopment() || app.Configuration.GetValue<bool>("OpenApi:Enabled");
        if (exposeDocs)
        {
            app.MapOpenApi().AllowAnonymous();
            app.MapScalarApiReference("/scalar", options => options.WithTitle("IAM Service API")).AllowAnonymous();
        }

        return app;
    }
}
