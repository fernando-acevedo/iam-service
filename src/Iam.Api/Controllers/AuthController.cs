using System.Security.Claims;
using Asp.Versioning;
using Iam.Api.Contracts;
using Iam.Api.RateLimiting;
using Iam.Application.Auth;
using Iam.Application.Common;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace Iam.Api.Controllers;

[ApiController]
[ApiVersion("1.0")]
[Route("api/v{version:apiVersion}/auth")]
public sealed class AuthController : ControllerBase
{
    [HttpPost("register")]
    [AllowAnonymous]
    [EnableRateLimiting(AuthRateLimitOptions.PolicyName)]
    [ProducesResponseType<RegisterResponse>(StatusCodes.Status201Created)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status403Forbidden)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Register(RegisterRequest request, [FromServices] RegisterUser useCase, CancellationToken ct)
    {
        var result = await useCase.ExecuteAsync(
            new RegisterUserCommand(request.Email!, request.Password!, request.FirstName!, request.LastName!, request.ClientId!), ct);
        // No existe aún un endpoint GET de usuario al que apuntar con Location (llega con el CRUD admin).
        return result.IsSuccess ? StatusCode(StatusCodes.Status201Created, new RegisterResponse(result.Value.UserId)) : ToProblem(result.Error);
    }

    [HttpPost("login")]
    [AllowAnonymous]
    [EnableRateLimiting(AuthRateLimitOptions.PolicyName)]
    [ProducesResponseType<LoginUserResult>(StatusCodes.Status200OK)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> Login(LoginRequest request, [FromServices] LoginUser useCase, CancellationToken ct)
    {
        var result = await useCase.ExecuteAsync(new LoginUserCommand(request.Email!, request.Password!, request.ClientId!), ct);
        return result.IsSuccess ? Ok(result.Value) : ToProblem(result.Error);
    }

    [HttpGet("me")]
    [Authorize]
    [ProducesResponseType<CurrentUser>(StatusCodes.Status200OK)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> Me([FromServices] GetCurrentUser useCase, CancellationToken ct)
    {
        if (!Guid.TryParse(User.FindFirstValue("sub"), out var userId))
        {
            return ToProblem(Error.Unauthorized("invalid_token"));
        }

        var result = await useCase.ExecuteAsync(userId, User.FindFirstValue("aud"), ct);
        return result.IsSuccess ? Ok(result.Value) : ToProblem(result.Error);
    }

    private ObjectResult ToProblem(Error error)
    {
        if (error is { Type: ErrorType.Validation, Details: { } details })
        {
            var validation = new ValidationProblemDetails(details.ToDictionary(d => d.Key, d => d.Value)) { Status = StatusCodes.Status400BadRequest };
            validation.Extensions["code"] = error.Code;
            return new ObjectResult(validation) { StatusCode = StatusCodes.Status400BadRequest };
        }

        var status = error.Type switch
        {
            ErrorType.Unauthorized => StatusCodes.Status401Unauthorized,
            ErrorType.Forbidden => StatusCodes.Status403Forbidden,
            ErrorType.Conflict => StatusCodes.Status409Conflict,
            _ => StatusCodes.Status400BadRequest,
        };
        var problem = new ProblemDetails { Status = status, Title = error.Code };
        problem.Extensions["code"] = error.Code;
        return new ObjectResult(problem) { StatusCode = status };
    }
}
