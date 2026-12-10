using System.Text.Json;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace Iam.Api.Health;

public static class HealthResponseWriter
{
    /// <summary>
    /// Detallado (descripciones y duraciones) solo en Development; en el resto solo estados.
    /// </summary>
    public static Func<HttpContext, HealthReport, Task> Create(bool detailed) =>
        (context, report) =>
        {
            context.Response.ContentType = "application/json";
            object payload = detailed
                ? new
                {
                    status = report.Status.ToString(),
                    totalDurationMs = (long)report.TotalDuration.TotalMilliseconds,
                    checks = report.Entries.ToDictionary(
                        e => e.Key,
                        e => (object)new
                        {
                            status = e.Value.Status.ToString(),
                            description = e.Value.Description,
                            durationMs = (long)e.Value.Duration.TotalMilliseconds,
                        }),
                }
                : new
                {
                    status = report.Status.ToString(),
                    checks = report.Entries.ToDictionary(
                        e => e.Key,
                        e => (object)new { status = e.Value.Status.ToString() }),
                };
            return context.Response.WriteAsync(JsonSerializer.Serialize(payload, JsonSerializerOptions.Web));
        };
}
