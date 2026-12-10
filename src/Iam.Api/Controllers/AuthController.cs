using System.Security.Claims;
using Asp.Versioning;
using Iam.Api.Contracts;
using Iam.Api.RateLimiting;
using Iam.Application.Auth;
using Iam.Application.Common;
using Iam.Domain.Entities;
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
        var result = await useCase.ExecuteAsync(new LoginUserCommand(
            request.Email!, request.Password!, request.ClientId!,
            HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString()), ct);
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

    [HttpPost("refresh")]
    [AllowAnonymous]
    [EnableRateLimiting(AuthRateLimitOptions.PolicyName)]
    [ProducesResponseType<LoginUserResult>(StatusCodes.Status200OK)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status409Conflict)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status429TooManyRequests)]
    public async Task<IActionResult> Refresh(RefreshRequest request, [FromServices] IRefreshTokenService refreshTokens, CancellationToken ct)
    {
        var result = await refreshTokens.RotateAsync(
            request.RefreshToken!, request.ClientId!, HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString(), ct);
        return result.IsSuccess ? Ok(result.Value) : ToProblem(result.Error);
    }

    /// <summary>Cierra la sesión del refresh token dado (toda su familia). Idempotente: responde 204 exista o no el token.</summary>
    [HttpPost("logout")]
    [AllowAnonymous]
    [EnableRateLimiting(AuthRateLimitOptions.PolicyName)]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status429TooManyRequests)]
    public async Task<IActionResult> Logout(LogoutRequest request, [FromServices] IRefreshTokenService refreshTokens, CancellationToken ct)
    {
        await refreshTokens.RevokeAsync(request.RefreshToken!, RefreshTokenRevocationReason.Logout, ct);
        return NoContent();
    }

    /// <summary>Cierra todas las sesiones del usuario: revoca sus refresh tokens y el access token actual deja de ser válido.</summary>
    [HttpPost("logout-all")]
    [Authorize]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> LogoutAll([FromServices] LogoutAll useCase, CancellationToken ct)
    {
        var result = await useCase.ExecuteAsync(CurrentUserId(), ct);
        return result.IsSuccess ? NoContent() : ToProblem(result.Error);
    }

    /// <summary>
    /// Cambia la contraseña del usuario autenticado. En caso de éxito se revocan TODAS sus sesiones (incluida la actual):
    /// el cliente debe volver a iniciar sesión. Una contraseña actual incorrecta responde 400 (errors.currentPassword) y cuenta para el lockout.
    /// </summary>
    [HttpPost("change-password")]
    [Authorize]
    [EnableRateLimiting(AuthRateLimitOptions.PolicyName)]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> ChangePassword(ChangePasswordRequest request, [FromServices] ChangePassword useCase, CancellationToken ct)
    {
        var result = await useCase.ExecuteAsync(CurrentUserId(), request.CurrentPassword!, request.NewPassword!, ct);
        return result.IsSuccess ? NoContent() : ToProblem(result.Error);
    }

    private Guid CurrentUserId() => Guid.TryParse(User.FindFirstValue("sub"), out var id) ? id : Guid.Empty;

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
