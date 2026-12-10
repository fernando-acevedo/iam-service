using Microsoft.AspNetCore.Authorization;

namespace Iam.Authorization;

public sealed class PermissionRequirement(string permission) : IAuthorizationRequirement
{
    public const string ClaimType = "perm";

    public string Permission { get; } = permission;
}
