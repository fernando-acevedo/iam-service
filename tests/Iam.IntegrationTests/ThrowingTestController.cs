using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Iam.IntegrationTests;

[ApiController]
[Asp.Versioning.ApiVersionNeutral]
[AllowAnonymous]
[Route("__test/throw")]
public sealed class ThrowingTestController : ControllerBase
{
    public const string Secret = "super-secret-internal-detail";

    [HttpGet]
    public IActionResult Get() => throw new InvalidOperationException(Secret);
}
