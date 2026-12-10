using System.Security.Claims;
using Iam.Application.Common;
using Microsoft.AspNetCore.Mvc;

namespace Iam.Api.Controllers;

public abstract class AdminControllerBase : ControllerBase
{
    /// <summary>Id del actor (claim "sub" del token); <see cref="Guid.Empty"/> si no es válido.</summary>
    protected Guid ActorId() => Guid.TryParse(User.FindFirstValue("sub"), out var id) ? id : Guid.Empty;

    protected ObjectResult ToProblem(Error error)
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
            ErrorType.NotFound => StatusCodes.Status404NotFound,
            _ => StatusCodes.Status400BadRequest,
        };
        var problem = new ProblemDetails { Status = status, Title = error.Code };
        problem.Extensions["code"] = error.Code;
        return new ObjectResult(problem) { StatusCode = status };
    }
}
