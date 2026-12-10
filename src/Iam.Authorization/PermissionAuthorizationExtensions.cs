using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Iam.Authorization;

public static class PermissionAuthorizationExtensions
{
    /// <summary>
    /// Registra el proveedor de políticas "perm:*" y el handler del claim <c>perm</c>.
    /// Envuelve (decorator) el <see cref="IAuthorizationPolicyProvider"/> registrado antes (o el por defecto) en lugar de pisarlo.
    /// </summary>
    public static IServiceCollection AddPermissionAuthorization(this IServiceCollection services)
    {
        services.AddAuthorization();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IAuthorizationHandler, PermissionAuthorizationHandler>());
        if (services.Any(d => d.ServiceType == typeof(PermissionAuthorizationMarker)))
        {
            return services;
        }

        services.AddSingleton<PermissionAuthorizationMarker>();
        var existing = services.LastOrDefault(d => d.ServiceType == typeof(IAuthorizationPolicyProvider));
        services.Replace(ServiceDescriptor.Singleton<IAuthorizationPolicyProvider>(sp =>
            new PermissionPolicyProvider(existing is null ? ActivatorUtilities.CreateInstance<DefaultAuthorizationPolicyProvider>(sp) : Resolve(sp, existing))));
        return services;
    }

    /// <summary>Respuestas 401/403 como problem+json (con "code"). Opt-in; requiere <c>AddProblemDetails()</c>.</summary>
    public static IServiceCollection AddProblemDetailsAuthorizationResults(this IServiceCollection services)
    {
        services.Replace(ServiceDescriptor.Singleton<IAuthorizationMiddlewareResultHandler, ProblemAuthorizationResultHandler>());
        return services;
    }

    private static IAuthorizationPolicyProvider Resolve(IServiceProvider sp, ServiceDescriptor descriptor) =>
        descriptor switch
        {
            { ImplementationInstance: IAuthorizationPolicyProvider instance } => instance,
            { ImplementationFactory: { } factory } => (IAuthorizationPolicyProvider)factory(sp),
            { ImplementationType: { } type } => (IAuthorizationPolicyProvider)ActivatorUtilities.CreateInstance(sp, type),
            _ => throw new InvalidOperationException("Unsupported IAuthorizationPolicyProvider registration."),
        };

    private sealed class PermissionAuthorizationMarker;
}
