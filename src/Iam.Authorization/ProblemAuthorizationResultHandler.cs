using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Mvc;

namespace Iam.Authorization;

/// <summary>Responde 401/403 como application/problem+json (con "code"), sin revelar qué permiso faltó.</summary>
public sealed class ProblemAuthorizationResultHandler(IProblemDetailsService problemDetails) : IAuthorizationMiddlewareResultHandler
{
    /// <summary>Clave de <c>HttpContext.Items</c> para sobreescribir el "code" del 401 (p. ej. "session_revoked").</summary>
    public const string CodeItemKey = "iam.auth.problem_code";

    private readonly AuthorizationMiddlewareResultHandler _default = new();

    public async Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult authorizeResult)
    {
        if (authorizeResult.Challenged || authorizeResult.Forbidden)
        {
            // El handler por defecto ejecuta Challenge/Forbid de los esquemas (WWW-Authenticate, status).
            await _default.HandleAsync(next, context, policy, authorizeResult);
            var challenged = authorizeResult.Challenged;
            var status = challenged ? StatusCodes.Status401Unauthorized : StatusCodes.Status403Forbidden;
            context.Response.StatusCode = status;
            var problem = new ProblemDetails
            {
                Status = status,
                Title = challenged ? "Unauthorized" : "Forbidden",
            };
            var code = challenged && context.Items.TryGetValue(CodeItemKey, out var custom) && custom is string c ? c : null;
            problem.Extensions["code"] = code ?? (challenged ? "unauthorized" : "forbidden");
            await problemDetails.TryWriteAsync(new ProblemDetailsContext { HttpContext = context, ProblemDetails = problem });
            return;
        }

        await _default.HandleAsync(next, context, policy, authorizeResult);
    }
}
