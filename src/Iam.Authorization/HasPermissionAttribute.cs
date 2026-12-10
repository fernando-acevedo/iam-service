using Microsoft.AspNetCore.Authorization;

namespace Iam.Authorization;

/// <summary>
/// Exige que el token contenga el permiso indicado (claim <c>perm</c>, comparación exacta).
/// Varios atributos en el mismo endpoint se combinan con AND. Para OR, definir una política nombrada
/// (<c>options.AddPolicy("x", p => p.RequireAssertion(...))</c>) y usar <c>[Authorize(Policy = "x")]</c>.
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true, Inherited = true)]
public sealed class HasPermissionAttribute : AuthorizeAttribute
{
    public const string PolicyPrefix = "perm:";

    public HasPermissionAttribute(string permission) : base(PolicyPrefix + permission)
    {
        Permission = permission;
    }

    public string Permission { get; }
}
