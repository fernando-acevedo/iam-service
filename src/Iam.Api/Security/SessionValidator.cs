using Iam.Application.Abstractions;
using Iam.Application.Users;
using Iam.Authorization;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;

namespace Iam.Api.Security;

/// <summary>
/// Valida, además de la firma del JWT, que el usuario (sub) siga existiendo, activo y sin bloqueo.
/// Solo se cachea el resultado positivo (TTL <c>Auth:SessionCacheSeconds</c>); <see cref="SessionRevoker"/> invalida la entrada del usuario.
/// Trade-off de diseño (§6): los consumidores externos (p. ej. inventario) validan el token solo localmente
/// y siguen aceptándolo hasta su expiración; esta revocación inmediata aplica únicamente a la API del IAM.
/// </summary>
public static class SessionValidator
{
    public const string SessionRevokedCode = "session_revoked";
    public const string CacheSecondsKey = "Auth:SessionCacheSeconds";
    public const int DefaultCacheSeconds = 30;

    public static async Task ValidateAsync(TokenValidatedContext context)
    {
        var http = context.HttpContext;
        var services = http.RequestServices;
        var sub = context.Principal?.FindFirst("sub")?.Value;
        if (!Guid.TryParse(sub, out var userId))
        {
            Fail(context);
            return;
        }

        var cache = services.GetRequiredService<IMemoryCache>();
        var key = SessionCacheKeys.For(userId);
        if (cache.TryGetValue(key, out _))
        {
            return;
        }

        var db = services.GetRequiredService<IIamDbContext>();
        var now = services.GetRequiredService<TimeProvider>().GetUtcNow();
        var valid = await db.Users.AsNoTracking()
            .AnyAsync(u => u.Id == userId && u.IsActive && (u.LockoutEnd == null || u.LockoutEnd <= now), http.RequestAborted);
        if (!valid)
        {
            Fail(context);
            return;
        }

        var seconds = services.GetRequiredService<IConfiguration>().GetValue(CacheSecondsKey, DefaultCacheSeconds);
        if (seconds > 0)
        {
            cache.Set(key, true, TimeSpan.FromSeconds(seconds));
        }
    }

    private static void Fail(TokenValidatedContext context)
    {
        context.HttpContext.Items[ProblemAuthorizationResultHandler.CodeItemKey] = SessionRevokedCode;
        context.Fail(SessionRevokedCode);
    }
}
