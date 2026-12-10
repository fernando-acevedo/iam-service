using System.Collections.Concurrent;
using Microsoft.AspNetCore.Authorization;

namespace Iam.Authorization;

/// <summary>Construye (y cachea) políticas "perm:&lt;permiso&gt;" al vuelo; el resto lo delega al proveedor envuelto (decorator).</summary>
public sealed class PermissionPolicyProvider(IAuthorizationPolicyProvider inner) : IAuthorizationPolicyProvider
{
    private readonly IAuthorizationPolicyProvider _fallback = inner;
    private readonly ConcurrentDictionary<string, AuthorizationPolicy> _cache = new(StringComparer.Ordinal);

    public Task<AuthorizationPolicy> GetDefaultPolicyAsync() => _fallback.GetDefaultPolicyAsync();

    public Task<AuthorizationPolicy?> GetFallbackPolicyAsync() => _fallback.GetFallbackPolicyAsync();

    public Task<AuthorizationPolicy?> GetPolicyAsync(string policyName)
    {
        if (policyName.StartsWith(HasPermissionAttribute.PolicyPrefix, StringComparison.Ordinal))
        {
            var policy = _cache.GetOrAdd(policyName, static name => new AuthorizationPolicyBuilder()
                .RequireAuthenticatedUser()
                .AddRequirements(new PermissionRequirement(name[HasPermissionAttribute.PolicyPrefix.Length..]))
                .Build());
            return Task.FromResult<AuthorizationPolicy?>(policy);
        }

        return _fallback.GetPolicyAsync(policyName);
    }
}
