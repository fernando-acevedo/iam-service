using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.Configuration;
using System.Text.Json;
using Shouldly;

namespace Iam.IntegrationTests;

[Collection("api")]
public class SmokeTests(IamApiFactory factory)
{
    private readonly HttpClient _client = factory.CreateClient();

    [Fact]
    public async Task Ping_ReturnsOk_WithBodyAndVersionHeader()
    {
        var response = await _client.GetAsync("/api/v1/ping", TestContext.Current.CancellationToken);

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        response.Headers.GetValues("api-supported-versions").ShouldContain("1.0");
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        doc.RootElement.GetProperty("status").GetString().ShouldBe("ok");
        doc.RootElement.GetProperty("version").GetString().ShouldBe("1.0");
    }

    [Fact]
    public async Task HealthLive_ReturnsOk()
    {
        var response = await _client.GetAsync("/health/live", TestContext.Current.CancellationToken);

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task HealthReady_WithoutDatabase_Returns503_WithSqlServerUnhealthy()
    {
        var response = await _client.GetAsync("/health/ready", TestContext.Current.CancellationToken);

        response.StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        doc.RootElement.GetProperty("checks").GetProperty("sqlserver").GetProperty("status").GetString().ShouldBe("Unhealthy");
    }

    [Fact]
    public async Task UnknownRoute_Anonymous_Returns401ProblemJson_WithTraceId()
    {
        // Con FallbackPolicy = RequireAuthenticatedUser, una ruta inexistente sin token responde 401 (no revela qué rutas existen).
        var response = await _client.GetAsync("/no-such-route", TestContext.Current.CancellationToken);

        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        response.Content.Headers.ContentType?.MediaType.ShouldBe("application/problem+json");
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        doc.RootElement.TryGetProperty("traceId", out var traceId).ShouldBeTrue();
        traceId.GetString().ShouldNotBeNullOrWhiteSpace();
    }

    [Fact]
    public async Task OpenApiDocument_Returns200_WithBearerSecurityScheme()
    {
        var response = await _client.GetAsync("/openapi/v1.json", TestContext.Current.CancellationToken);

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        var schemes = doc.RootElement.GetProperty("components").GetProperty("securitySchemes");
        schemes.GetProperty("Bearer").GetProperty("scheme").GetString().ShouldBe("bearer");
    }

    [Fact]
    public async Task OpenApiDocument_ListsUsersEndpoints_WithResponseCodes()
    {
        var response = await _client.GetAsync("/openapi/v1.json", TestContext.Current.CancellationToken);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        var paths = doc.RootElement.GetProperty("paths");

        paths.GetProperty("/api/v1/users").GetProperty("post").GetProperty("responses").TryGetProperty("201", out _).ShouldBeTrue();
        paths.GetProperty("/api/v1/users/{id}").GetProperty("get").GetProperty("responses").TryGetProperty("404", out _).ShouldBeTrue();
        paths.GetProperty("/api/v1/users/{id}").GetProperty("delete").GetProperty("responses").TryGetProperty("409", out _).ShouldBeTrue();
        paths.GetProperty("/api/v1/users/{id}/roles").GetProperty("put").GetProperty("responses").TryGetProperty("204", out _).ShouldBeTrue();
        paths.GetProperty("/api/v1/users/{id}/lock").GetProperty("post").GetProperty("responses").TryGetProperty("409", out _).ShouldBeTrue();
        paths.GetProperty("/api/v1/users/{id}/unlock").GetProperty("post").GetProperty("responses").TryGetProperty("204", out _).ShouldBeTrue();
        paths.GetProperty("/api/v1/roles").GetProperty("post").GetProperty("responses").TryGetProperty("201", out _).ShouldBeTrue();
        paths.GetProperty("/api/v1/roles/{id}").GetProperty("delete").GetProperty("responses").TryGetProperty("409", out _).ShouldBeTrue();
        paths.GetProperty("/api/v1/roles/{id}/permissions").GetProperty("put").GetProperty("responses").TryGetProperty("204", out _).ShouldBeTrue();
        paths.GetProperty("/api/v1/permissions").GetProperty("post").GetProperty("responses").TryGetProperty("201", out _).ShouldBeTrue();
        paths.GetProperty("/api/v1/permissions/{id}").GetProperty("delete").GetProperty("responses").TryGetProperty("409", out _).ShouldBeTrue();
        paths.GetProperty("/api/v1/auth/refresh").GetProperty("post").GetProperty("responses").TryGetProperty("409", out _).ShouldBeTrue();
        paths.GetProperty("/api/v1/auth/logout").GetProperty("post").GetProperty("responses").TryGetProperty("204", out _).ShouldBeTrue();
        paths.GetProperty("/api/v1/auth/logout-all").GetProperty("post").GetProperty("responses").TryGetProperty("401", out _).ShouldBeTrue();
        paths.GetProperty("/api/v1/auth/change-password").GetProperty("post").GetProperty("responses").TryGetProperty("400", out _).ShouldBeTrue();
        paths.GetProperty("/api/v1/users/{id}/sessions").GetProperty("get").GetProperty("responses").TryGetProperty("200", out _).ShouldBeTrue();
        paths.GetProperty("/api/v1/users/{id}/sessions/{familyId}").GetProperty("delete").GetProperty("responses").TryGetProperty("404", out _).ShouldBeTrue();
        paths.GetProperty("/api/v1/applications").GetProperty("get").GetProperty("responses").TryGetProperty("200", out _).ShouldBeTrue();
        paths.GetProperty("/api/v1/applications/{id}").GetProperty("put").GetProperty("responses").TryGetProperty("409", out _).ShouldBeTrue();
    }

    [Fact]
    public async Task UnhandledException_Returns500ProblemJson_WithoutInternalDetails()
    {
        var response = await _client.GetAsync("/__test/throw", TestContext.Current.CancellationToken);

        response.StatusCode.ShouldBe(HttpStatusCode.InternalServerError);
        response.Content.Headers.ContentType?.MediaType.ShouldBe("application/problem+json");
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        body.ShouldNotContain(ThrowingTestController.Secret);
        body.ShouldNotContain("InvalidOperationException");
        body.ShouldNotContain(" at ");
        using var doc = JsonDocument.Parse(body);
        doc.RootElement.TryGetProperty("traceId", out _).ShouldBeTrue();
        doc.RootElement.TryGetProperty("detail", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task Me_WithoutToken_Returns401ProblemJson()
    {
        var response = await _client.GetAsync("/api/v1/auth/me", TestContext.Current.CancellationToken);

        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        response.Content.Headers.ContentType?.MediaType.ShouldBe("application/problem+json");
    }

    [Fact]
    public async Task Login_WithInvalidBody_Returns400_WithoutTouchingDatabase()
    {
        var response = await _client.PostAsJsonAsync("/api/v1/auth/login", new { email = "not-an-email" }, TestContext.Current.CancellationToken);

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        doc.RootElement.GetProperty("code").GetString().ShouldBe("validation_failed");
        var errors = doc.RootElement.GetProperty("errors");
        errors.TryGetProperty("password", out _).ShouldBeTrue();
        errors.TryGetProperty("clientId", out _).ShouldBeTrue();
    }

    [Fact]
    public async Task AuthEndpoints_ExceedingRateLimit_Return429_WithRetryAfter()
    {
        using var limited = factory.WithWebHostBuilder(b => b.ConfigureAppConfiguration((_, config) =>
            config.AddInMemoryCollection(new Dictionary<string, string?> { ["RateLimiting:Auth:PermitLimit"] = "2" })));
        var client = limited.CreateClient();

        HttpResponseMessage? last = null;
        for (var i = 0; i < 3; i++)
        {
            last = await client.PostAsJsonAsync("/api/v1/auth/login", new { }, TestContext.Current.CancellationToken);
        }

        last!.StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
        last.Headers.Contains("Retry-After").ShouldBeTrue();
        last.Content.Headers.ContentType?.MediaType.ShouldBe("application/problem+json");
    }

    [Fact]
    public async Task RefreshEndpoint_ExceedingRateLimit_Returns429()
    {
        using var limited = factory.WithWebHostBuilder(b => b.ConfigureAppConfiguration((_, config) =>
            config.AddInMemoryCollection(new Dictionary<string, string?> { ["RateLimiting:Auth:PermitLimit"] = "2" })));
        var client = limited.CreateClient();

        HttpResponseMessage? last = null;
        for (var i = 0; i < 3; i++)
        {
            last = await client.PostAsJsonAsync("/api/v1/auth/refresh", new { }, TestContext.Current.CancellationToken);
        }

        last!.StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
    }
}
