using System.Net;
using System.Text.Json;
using Shouldly;

namespace Iam.IntegrationTests;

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
    public async Task UnknownRoute_Returns404ProblemJson_WithTraceId()
    {
        var response = await _client.GetAsync("/no-such-route", TestContext.Current.CancellationToken);

        response.StatusCode.ShouldBe(HttpStatusCode.NotFound);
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
}
