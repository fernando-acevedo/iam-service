using Iam.Authorization;
using Iam.Domain.Constants;
using Microsoft.AspNetCore.Mvc;

namespace Iam.IntegrationTests;

/// <summary>Controller solo de tests para probar [HasPermission] sin endpoints admin.</summary>
[ApiController]
[Asp.Versioning.ApiVersionNeutral]
[Route("__test/perm")]
public sealed class PermissionTestController : ControllerBase
{
    [HttpGet("single")]
    [HasPermission(Permissions.Iam.UsersRead)]
    public IActionResult Single() => Ok();

    [HttpGet("both")]
    [HasPermission(Permissions.Iam.UsersRead)]
    [HasPermission(Permissions.Iam.UsersManage)]
    public IActionResult Both() => Ok();

    [HttpGet("authenticated")]
    public IActionResult Authenticated() => Ok();
}
