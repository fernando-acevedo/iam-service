using Asp.Versioning;
using Iam.Api.Contracts;
using Iam.Application.Applications;
using Iam.Authorization;
using Iam.Domain.Constants;
using Microsoft.AspNetCore.Mvc;

namespace Iam.Api.Controllers;

[ApiController]
[ApiVersion("1.0")]
[Route("api/v{version:apiVersion}/applications")]
[HasPermission(Permissions.Iam.ApplicationsManage)]
public sealed class ApplicationsController : AdminControllerBase
{
    [HttpGet]
    [ProducesResponseType<IReadOnlyList<ApplicationItem>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status403Forbidden)]
    public async Task<IActionResult> List([FromServices] ListApplications useCase, CancellationToken ct)
    {
        var result = await useCase.ExecuteAsync(ct);
        return result.IsSuccess ? Ok(result.Value) : ToProblem(result.Error);
    }

    [HttpGet("{id:guid}")]
    [ProducesResponseType<ApplicationItem>(StatusCodes.Status200OK)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status403Forbidden)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> Get(Guid id, [FromServices] GetApplication useCase, CancellationToken ct)
    {
        var result = await useCase.ExecuteAsync(id, ct);
        return result.IsSuccess ? Ok(result.Value) : ToProblem(result.Error);
    }

    [HttpPost]
    [ProducesResponseType<ApplicationItem>(StatusCodes.Status201Created)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status403Forbidden)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Create(CreateApplicationRequest request, [FromServices] CreateApplication useCase, CancellationToken ct)
    {
        var result = await useCase.ExecuteAsync(
            new CreateApplicationCommand(request.ClientId!, request.Name!, request.Audience!, request.AllowSelfRegistration!.Value, request.DefaultRoleId), ct);
        return result.IsSuccess
            ? CreatedAtAction(nameof(Get), new { id = result.Value.Id }, result.Value)
            : ToProblem(result.Error);
    }

    [HttpPut("{id:guid}")]
    [ProducesResponseType<ApplicationItem>(StatusCodes.Status200OK)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status403Forbidden)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status404NotFound)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Update(Guid id, UpdateApplicationRequest request, [FromServices] UpdateApplication useCase, CancellationToken ct)
    {
        var result = await useCase.ExecuteAsync(
            new UpdateApplicationCommand(id, request.Name!, request.Audience!, request.AllowSelfRegistration!.Value, request.DefaultRoleId, request.IsActive!.Value), ct);
        return result.IsSuccess ? Ok(result.Value) : ToProblem(result.Error);
    }
}
