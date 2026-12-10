using Asp.Versioning;
using Iam.Api.Contracts;
using Iam.Application.Auth;
using Iam.Application.Users;
using Iam.Authorization;
using Iam.Domain.Constants;
using Microsoft.AspNetCore.Mvc;

namespace Iam.Api.Controllers;

[ApiController]
[ApiVersion("1.0")]
[Route("api/v{version:apiVersion}/users")]
public sealed class UsersController : AdminControllerBase
{
    [HttpGet]
    [HasPermission(Permissions.Iam.UsersRead)]
    [ProducesResponseType<PagedResult<UserSummary>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status403Forbidden)]
    public async Task<IActionResult> List([FromQuery] ListUsersRequest request, [FromServices] ListUsers useCase, CancellationToken ct)
    {
        var result = await useCase.ExecuteAsync(
            new ListUsersQuery(request.Page ?? 1, request.PageSize ?? 20, request.Search, request.IsActive, request.RoleId), ct);
        return result.IsSuccess ? Ok(result.Value) : ToProblem(result.Error);
    }

    [HttpGet("{id:guid}")]
    [HasPermission(Permissions.Iam.UsersRead)]
    [ProducesResponseType<UserDetail>(StatusCodes.Status200OK)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status403Forbidden)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> Get(Guid id, [FromServices] GetUser useCase, CancellationToken ct)
    {
        var result = await useCase.ExecuteAsync(id, ct);
        return result.IsSuccess ? Ok(result.Value) : ToProblem(result.Error);
    }

    [HttpPost]
    [HasPermission(Permissions.Iam.UsersManage)]
    [ProducesResponseType<UserDetail>(StatusCodes.Status201Created)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status403Forbidden)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Create(CreateUserRequest request, [FromServices] CreateUser useCase, CancellationToken ct)
    {
        var result = await useCase.ExecuteAsync(
            new CreateUserCommand(ActorId(), request.Email!, request.FirstName!, request.LastName!, request.Password!, request.RoleIds!), ct);
        return result.IsSuccess
            ? CreatedAtAction(nameof(Get), new { id = result.Value.Id }, result.Value)
            : ToProblem(result.Error);
    }

    [HttpPut("{id:guid}")]
    [HasPermission(Permissions.Iam.UsersManage)]
    [ProducesResponseType<UserDetail>(StatusCodes.Status200OK)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status403Forbidden)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status404NotFound)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Update(Guid id, UpdateUserRequest request, [FromServices] UpdateUser useCase, CancellationToken ct)
    {
        var result = await useCase.ExecuteAsync(new UpdateUserCommand(id, ActorId(), request.FirstName!, request.LastName!, request.IsActive!.Value), ct);
        return result.IsSuccess ? Ok(result.Value) : ToProblem(result.Error);
    }

    [HttpDelete("{id:guid}")]
    [HasPermission(Permissions.Iam.UsersManage)]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status403Forbidden)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status404NotFound)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Delete(Guid id, [FromServices] DeactivateUser useCase, CancellationToken ct)
    {
        var result = await useCase.ExecuteAsync(id, ActorId(), ct);
        return result.IsSuccess ? NoContent() : ToProblem(result.Error);
    }

    [HttpPut("{id:guid}/roles")]
    [HasPermission(Permissions.Iam.UsersManage)]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status403Forbidden)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status404NotFound)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> SetRoles(Guid id, SetUserRolesRequest request, [FromServices] SetUserRoles useCase, CancellationToken ct)
    {
        var result = await useCase.ExecuteAsync(id, ActorId(), request.RoleIds!, ct);
        return result.IsSuccess ? NoContent() : ToProblem(result.Error);
    }

    [HttpPost("{id:guid}/lock")]
    [HasPermission(Permissions.Iam.UsersManage)]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status403Forbidden)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status404NotFound)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Lock(Guid id, [FromBody] LockUserRequest? request, [FromServices] LockUser useCase, CancellationToken ct)
    {
        var result = await useCase.ExecuteAsync(id, ActorId(), request?.Until, ct);
        return result.IsSuccess ? NoContent() : ToProblem(result.Error);
    }

    [HttpPost("{id:guid}/unlock")]
    [HasPermission(Permissions.Iam.UsersManage)]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status403Forbidden)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> Unlock(Guid id, [FromServices] UnlockUser useCase, CancellationToken ct)
    {
        var result = await useCase.ExecuteAsync(id, ct);
        return result.IsSuccess ? NoContent() : ToProblem(result.Error);
    }

    [HttpGet("{id:guid}/sessions")]
    [HasPermission(Permissions.Iam.UsersRead)]
    [ProducesResponseType<IReadOnlyList<UserSession>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status403Forbidden)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> ListSessions(Guid id, [FromServices] ListUserSessions useCase, CancellationToken ct)
    {
        var result = await useCase.ExecuteAsync(id, ct);
        return result.IsSuccess ? Ok(result.Value) : ToProblem(result.Error);
    }

    [HttpDelete("{id:guid}/sessions/{familyId:guid}")]
    [HasPermission(Permissions.Iam.UsersManage)]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status403Forbidden)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> RevokeSession(Guid id, Guid familyId, [FromServices] RevokeUserSession useCase, CancellationToken ct)
    {
        var result = await useCase.ExecuteAsync(id, familyId, ct);
        return result.IsSuccess ? NoContent() : ToProblem(result.Error);
    }
}
