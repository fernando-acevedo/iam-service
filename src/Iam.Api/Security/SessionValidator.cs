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
        var tokenStamp = context.Principal?.FindFirst(SecurityStampClaim.Name)?.Value;
        if (tokenStamp is null)
        {
            // sst es obligatorio: un access token sin huella del stamp no puede revocarse y se rechaza.
            Fail(context);
            return;
        }

        if (cache.TryGetValue(key, out string? cachedStamp))
        {
            if (tokenStamp != cachedStamp)
            {
                Fail(context);
            }

            return;
        }

        var db = services.GetRequiredService<IIamDbContext>();
        var now = services.GetRequiredService<TimeProvider>().GetUtcNow();
        var row = await db.Users.AsNoTracking()
            .Where(u => u.Id == userId && u.IsActive && (u.LockoutEnd == null || u.LockoutEnd <= now))
            .Select(u => new { u.SecurityStamp })
            .FirstOrDefaultAsync(http.RequestAborted);
        var currentStamp = SecurityStampClaim.For(row?.SecurityStamp);
        if (row is null || tokenStamp != currentStamp)
        {
            Fail(context);
            return;
        }

        // Carrera conocida y aceptada: si una revocación ocurre entre la lectura de arriba y este Set, se puede cachear el stamp viejo.
        // La ventana máxima es el TTL de la caché (30 s por defecto), tras el cual se relee de la base. Se elige esto en lugar de un
        // "version check" extra por simplicidad.
        var seconds = services.GetRequiredService<IConfiguration>().GetValue(CacheSecondsKey, DefaultCacheSeconds);
        if (seconds > 0)
        {
            cache.Set(key, currentStamp, TimeSpan.FromSeconds(seconds));
        }
    }

    private static void Fail(TokenValidatedContext context)
    {
        context.HttpContext.Items[ProblemAuthorizationResultHandler.CodeItemKey] = SessionRevokedCode;
        context.Fail(SessionRevokedCode);
    }
}
