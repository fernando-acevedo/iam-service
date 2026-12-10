using System.Globalization;
using System.Threading.RateLimiting;
using FluentValidation;
using Iam.Api.RateLimiting;
using Iam.Api.Validation;
using Iam.Application.Auth;
using Iam.Application.Applications;
using Iam.Application.Permissions;
using Iam.Application.Roles;
using Iam.Application.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;

namespace Iam.Api.Extensions;

public static class ApplicationExtensions
{
    public static IServiceCollection AddIamControllers(this IServiceCollection services)
    {
        services.AddControllers(options =>
        {
            options.Filters.Add<ValidationFilter>();
            // La validación de entrada la hace FluentValidation (formato de errores uniforme).
            options.SuppressImplicitRequiredAttributeForNonNullableReferenceTypes = true;
        });
        services.AddValidatorsFromAssemblyContaining<RegisterRequestValidator>();
        return services;
    }

    public static IServiceCollection AddIamUseCases(this IServiceCollection services)
    {
        services.AddScoped<RegisterUser>();
        services.AddScoped<LoginUser>();
        services.AddScoped<IRefreshTokenService, RefreshTokenService>();
        services.AddScoped<GetCurrentUser>();
        services.AddScoped<LogoutAll>();
        services.AddScoped<ChangePassword>();
        services.AddScoped<ListUserSessions>();
        services.AddScoped<RevokeUserSession>();
        services.AddScoped<SessionRevoker>();
        services.AddScoped<UserGuards>();
        services.AddScoped<PrivilegeGuard>();
        services.AddScoped<UserReader>();
        services.AddScoped<ListUsers>();
        services.AddScoped<GetUser>();
        services.AddScoped<CreateUser>();
        services.AddScoped<UpdateUser>();
        services.AddScoped<DeactivateUser>();
        services.AddScoped<SetUserRoles>();
        services.AddScoped<LockUser>();
        services.AddScoped<UnlockUser>();
        services.AddScoped<ListRoles>();
        services.AddScoped<GetRole>();
        services.AddScoped<CreateRole>();
        services.AddScoped<UpdateRole>();
        services.AddScoped<DeleteRole>();
        services.AddScoped<SetRolePermissions>();
        services.AddScoped<ListPermissions>();
        services.AddScoped<GetPermission>();
        services.AddScoped<CreatePermission>();
        services.AddScoped<DeletePermission>();
        services.AddScoped<ApplicationReader>();
        services.AddScoped<ListApplications>();
        services.AddScoped<GetApplication>();
        services.AddScoped<CreateApplication>();
        services.AddScoped<UpdateApplication>();
        return services;
    }

    public static IServiceCollection AddIamRateLimiting(this IServiceCollection services)
    {
        services.AddOptions<AuthRateLimitOptions>()
            .Configure<IConfiguration>((o, config) => config.GetSection(AuthRateLimitOptions.SectionName).Bind(o))
            .ValidateDataAnnotations()
            .ValidateOnStart();

        services.AddOptions<RateLimiterOptions>().Configure<IOptions<AuthRateLimitOptions>>((options, auth) =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.AddPolicy(AuthRateLimitOptions.PolicyName, httpContext =>
                RateLimitPartition.GetFixedWindowLimiter(
                    httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                    _ => new FixedWindowRateLimiterOptions
                    {
                        PermitLimit = auth.Value.PermitLimit,
                        Window = TimeSpan.FromSeconds(auth.Value.WindowSeconds),
                        QueueLimit = 0,
                    }));
            options.OnRejected = async (context, ct) =>
            {
                var http = context.HttpContext;
                if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter))
                {
                    http.Response.Headers.RetryAfter = ((int)Math.Ceiling(retryAfter.TotalSeconds)).ToString(CultureInfo.InvariantCulture);
                }

                var problem = new ProblemDetails { Status = StatusCodes.Status429TooManyRequests, Title = "Too many requests." };
                problem.Extensions["code"] = "rate_limited";
                await http.RequestServices.GetRequiredService<IProblemDetailsService>().WriteAsync(new ProblemDetailsContext
                {
                    HttpContext = http,
                    ProblemDetails = problem,
                });
            };
        });
        services.AddRateLimiter(_ => { });
        return services;
    }
}
