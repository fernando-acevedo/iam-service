using Microsoft.AspNetCore.Authorization;

namespace Iam.Authorization;

/// <summary>Satisface el requisito si existe un claim <c>perm</c> con el valor exacto (ordinal, sin wildcards).</summary>
public sealed class PermissionAuthorizationHandler : AuthorizationHandler<PermissionRequirement>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, PermissionRequirement requirement)
    {
        if (context.User.Claims.Any(c =>
                string.Equals(c.Type, PermissionRequirement.ClaimType, StringComparison.Ordinal) &&
                string.Equals(c.Value, requirement.Permission, StringComparison.Ordinal)))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}
