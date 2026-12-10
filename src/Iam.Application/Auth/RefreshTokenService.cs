using System.Security.Cryptography;
using System.Text;
using Iam.Application.Abstractions;
using Iam.Application.Common;
using Iam.Application.Options;
using Iam.Domain.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Iam.Application.Auth;

/// <summary>Refresh token recién emitido: el valor en claro solo existe en esta respuesta.</summary>
public sealed record IssuedRefreshToken(string Token, DateTimeOffset ExpiresAt);

public interface IRefreshTokenService
{
    Task<IssuedRefreshToken> IssueAsync(
        User user, ClientApplication app, string? ip, string? userAgent, Guid? familyId = null, DateTimeOffset? absoluteExpiresAt = null, CancellationToken ct = default);

    Task<Result<LoginUserResult>> RotateAsync(string rawToken, string clientId, string? ip, string? userAgent, CancellationToken ct = default);

    /// <summary>Logout: idempotente. Revoca los tokens activos de la familia del token dado (inexistente o ya revocado: OK).</summary>
    Task RevokeAsync(string rawToken, RefreshTokenRevocationReason reason, CancellationToken ct = default);

    Task<int> RevokeAllForUserAsync(Guid userId, RefreshTokenRevocationReason reason, CancellationToken ct = default);

    Task<int> RevokeFamilyAsync(Guid familyId, RefreshTokenRevocationReason reason, CancellationToken ct = default);

    /// <summary>
    /// Ejecuta <paramref name="work"/> en una transacción con el lock de aplicación exclusivo del usuario (<c>iam:rt:{userId}</c>),
    /// que serializa rotaciones y revocaciones. Reentrante: si ya hay una transacción abierta solo toma el lock (se libera al cerrarla).
    /// </summary>
    Task<T> RunUnderUserLockAsync<T>(Guid userId, Func<Task<T>> work, CancellationToken ct = default);

    /// <summary>
    /// Borra familias completas: sin ninguna fila activa y con todas sus filas vencidas/revocadas antes de <paramref name="olderThan"/>.
    /// Nunca borra filas sueltas de una familia viva (se perdería la detección de reuso del rotado).
    /// </summary>
    Task<int> DeleteExpiredAsync(DateTimeOffset olderThan, CancellationToken ct = default);
}

public static class RefreshTokenHasher
{
    /// <summary>SHA-256 en hex mayúsculas (64 caracteres).</summary>
    public static string Hash(string rawToken) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(rawToken)));

    /// <summary>256 bits aleatorios en Base64Url.</summary>
    public static string Generate() => Base64Url(RandomNumberGenerator.GetBytes(32));

    private static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}

public sealed class RefreshTokenService(
    IIamDbContext db,
    UserManager<User> users,
    IAccessTokenIssuer issuer,
    IPermissionResolver permissionResolver,
    IOptions<JwtOptions> options,
    TimeProvider time,
    ILogger<RefreshTokenService> logger) : IRefreshTokenService
{
    public const string InvalidRefreshToken = "invalid_refresh_token";
    public const string AlreadyRotated = "refresh_token_already_rotated";

    private readonly JwtOptions _jwt = options.Value;

    public async Task<IssuedRefreshToken> IssueAsync(
        User user, ClientApplication app, string? ip, string? userAgent, Guid? familyId = null, DateTimeOffset? absoluteExpiresAt = null, CancellationToken ct = default)
    {
        var now = time.GetUtcNow();
        var (entity, raw) = Build(user.Id, app.Id, familyId ?? Guid.NewGuid(), absoluteExpiresAt ?? now.AddDays(_jwt.RefreshTokenAbsoluteDays), now, ip, userAgent);
        db.RefreshTokens.Add(entity);
        await db.SaveChangesAsync(ct);
        return new IssuedRefreshToken(raw, entity.ExpiresAt);
    }

    public async Task<Result<LoginUserResult>> RotateAsync(string rawToken, string clientId, string? ip, string? userAgent, CancellationToken ct = default)
    {
        var invalid = Error.Unauthorized(InvalidRefreshToken);
        var hash = RefreshTokenHasher.Hash(rawToken);
        var token = await db.RefreshTokens.AsNoTracking().FirstOrDefaultAsync(t => t.TokenHash == hash, ct);
        if (token is null)
        {
            return invalid;
        }

        var app = await db.ClientApplications.AsNoTracking().FirstOrDefaultAsync(a => a.Id == token.ApplicationId, ct);
        if (app is null || !app.IsActive || app.ClientId != clientId)
        {
            return invalid;
        }

        var now = time.GetUtcNow();
        if (token.RevokedAt is not null)
        {
            return await HandleRevokedAsync(token, ip, now, ct);
        }

        if (!token.IsActive(now))
        {
            return invalid;
        }

        var user = await users.FindByIdAsync(token.UserId.ToString());
        if (user is null || !user.IsActive)
        {
            await RevokeFamilyCoreAsync(token.UserId, token.FamilyId, RefreshTokenRevocationReason.UserDisabled, ct);
            return invalid;
        }

        if (await users.IsLockedOutAsync(user))
        {
            // Un bloqueo es temporal: se rechaza sin revocar, así al vencer el lockout la sesión sigue.
            return invalid;
        }

        var issued = await RotateCoreAsync(token, now, ip, userAgent, ct);
        if (issued is null)
        {
            // Otra rotación concurrente (o una revocación) ganó la carrera entre la lectura y la actualización condicional.
            return Error.Conflict(AlreadyRotated);
        }

        var roles = (await users.GetRolesAsync(user)).ToArray();
        var access = issuer.Issue(user, roles, app, await permissionResolver.GetPermissionsAsync(user.Id, app.Id, ct));
        return new LoginUserResult(access.Token, access.ExpiresAt, issued.Token, issued.ExpiresAt, LoginUser.TokenType);
    }

    public async Task<T> RunUnderUserLockAsync<T>(Guid userId, Func<Task<T>> work, CancellationToken ct = default)
    {
        if (db.Database.CurrentTransaction is not null)
        {
            await AcquireUserLockAsync(userId, ct);
            return await work();
        }

        var strategy = db.Database.CreateExecutionStrategy();
        return await strategy.ExecuteAsync(async () =>
        {
            await using var tx = await db.Database.BeginTransactionAsync(ct);
            await AcquireUserLockAsync(userId, ct);
            var result = await work();
            await tx.CommitAsync(ct);
            return result;
        });
    }

    private async Task AcquireUserLockAsync(Guid userId, CancellationToken ct) =>
        await db.Database.ExecuteSqlRawAsync(
            "DECLARE @r int; EXEC @r = sp_getapplock @Resource = {0}, @LockMode = 'Exclusive', @LockOwner = 'Transaction', @LockTimeout = 15000; "
            + "IF @r < 0 THROW 50002, 'Could not acquire refresh token lock', 1;",
            [$"iam:rt:{userId}"],
            ct);

    // Token ya revocado. Si fue rotado hace menos que la ventana de gracia es una carrera legítima del cliente (dos requests
    // con el mismo token): se responde 409 SIN revocar la familia, porque el request ganador ya recibió el token nuevo.
    // Alternativa descartada: reemitir el mismo hijo al perdedor; exigiría guardar el token en claro (o cifrado reversible).
    // Rotado fuera de la gracia es reuso: se revoca toda la familia activa. Revocado por cualquier otra razón (logout, admin, etc.)
    // es simplemente un token inválido: no es reuso, no se loguea ni se revoca nada más.
    private async Task<Result<LoginUserResult>> HandleRevokedAsync(RefreshToken token, string? ip, DateTimeOffset now, CancellationToken ct)
    {
        if (token.RevokedReason != RefreshTokenRevocationReason.Rotated)
        {
            return Error.Unauthorized(InvalidRefreshToken);
        }

        if (now - token.RevokedAt!.Value <= TimeSpan.FromSeconds(_jwt.RefreshTokenReuseGraceSeconds))
        {
            return Error.Conflict(AlreadyRotated);
        }

        await RevokeFamilyCoreAsync(token.UserId, token.FamilyId, RefreshTokenRevocationReason.ReuseDetected, ct);
        logger.LogWarning(
            "Refresh token reuse detected: revoked family {FamilyId} of user {UserId} (ip {Ip})", token.FamilyId, token.UserId, ip);
        return Error.Unauthorized(InvalidRefreshToken);
    }

    // Marca el viejo como rotado con una actualización condicional (RevokedAt IS NULL) y emite el hijo en la misma transacción.
    // Devuelve null si el viejo ya no estaba activo (perdió la carrera).
    private async Task<IssuedRefreshToken?> RotateCoreAsync(RefreshToken old, DateTimeOffset now, string? ip, string? userAgent, CancellationToken ct)
    {
        var strategy = db.Database.CreateExecutionStrategy();
        return await strategy.ExecuteAsync(async () =>
        {
            var (child, raw) = Build(old.UserId, old.ApplicationId, old.FamilyId, old.AbsoluteExpiresAt, now, ip, userAgent);
            await using var tx = await db.Database.BeginTransactionAsync(ct);
            try
            {
                await AcquireUserLockAsync(old.UserId, ct);
                var childId = child.Id;
                var affected = await db.RefreshTokens
                    .Where(t => t.Id == old.Id && t.RevokedAt == null)
                    .ExecuteUpdateAsync(s => s
                        .SetProperty(t => t.RevokedAt, now)
                        .SetProperty(t => t.RevokedReason, RefreshTokenRevocationReason.Rotated)
                        .SetProperty(t => t.ReplacedByTokenId, childId), ct);
                if (affected == 0)
                {
                    await tx.RollbackAsync(ct);
                    return null;
                }

                db.RefreshTokens.Add(child);
                await db.SaveChangesAsync(ct);
                await tx.CommitAsync(ct);
                return new IssuedRefreshToken(raw, child.ExpiresAt);
            }
            catch
            {
                db.Entry(child).State = EntityState.Detached;
                throw;
            }
        });
    }

    public async Task RevokeAsync(string rawToken, RefreshTokenRevocationReason reason, CancellationToken ct = default)
    {
        var hash = RefreshTokenHasher.Hash(rawToken);
        var row = await db.RefreshTokens.AsNoTracking().Where(t => t.TokenHash == hash).Select(t => new { t.UserId, t.FamilyId }).FirstOrDefaultAsync(ct);
        if (row is not null)
        {
            await RevokeFamilyCoreAsync(row.UserId, row.FamilyId, reason, ct);
        }
    }

    public async Task<int> RevokeAllForUserAsync(Guid userId, RefreshTokenRevocationReason reason, CancellationToken ct = default) =>
        await RunUnderUserLockAsync(userId, async () =>
        {
            var now = time.GetUtcNow();
            return await db.RefreshTokens
                .Where(t => t.UserId == userId && t.RevokedAt == null)
                .ExecuteUpdateAsync(s => s.SetProperty(t => t.RevokedAt, now).SetProperty(t => t.RevokedReason, reason), ct);
        }, ct);

    public async Task<int> RevokeFamilyAsync(Guid familyId, RefreshTokenRevocationReason reason, CancellationToken ct = default)
    {
        var userId = await db.RefreshTokens.AsNoTracking().Where(t => t.FamilyId == familyId).Select(t => (Guid?)t.UserId).FirstOrDefaultAsync(ct);
        return userId is null ? 0 : await RevokeFamilyCoreAsync(userId.Value, familyId, reason, ct);
    }

    private async Task<int> RevokeFamilyCoreAsync(Guid userId, Guid familyId, RefreshTokenRevocationReason reason, CancellationToken ct) =>
        await RunUnderUserLockAsync(userId, async () =>
        {
            var now = time.GetUtcNow();
            return await db.RefreshTokens
                .Where(t => t.FamilyId == familyId && t.RevokedAt == null)
                .ExecuteUpdateAsync(s => s.SetProperty(t => t.RevokedAt, now).SetProperty(t => t.RevokedReason, reason), ct);
        }, ct);

    public async Task<int> DeleteExpiredAsync(DateTimeOffset olderThan, CancellationToken ct = default)
    {
        var now = time.GetUtcNow();
        // Una fila "bloquea" el borrado de su familia si está activa o si alguna de sus fechas (vencimiento sliding/absoluto,
        // revocación) no es anterior a olderThan. Solo se borran filas de familias sin filas bloqueantes.
        return await db.RefreshTokens
            .Where(t => !db.RefreshTokens.Any(o => o.FamilyId == t.FamilyId
                && ((o.RevokedAt == null && o.ExpiresAt > now)
                    || o.AbsoluteExpiresAt >= olderThan
                    || o.ExpiresAt >= olderThan
                    || (o.RevokedAt != null && o.RevokedAt >= olderThan))))
            .ExecuteDeleteAsync(ct);
    }

    private (RefreshToken Entity, string Raw) Build(
        Guid userId, Guid applicationId, Guid familyId, DateTimeOffset absoluteExpiresAt, DateTimeOffset now, string? ip, string? userAgent)
    {
        var raw = RefreshTokenHasher.Generate();
        var sliding = now.AddDays(_jwt.RefreshTokenDays);
        var expires = sliding < absoluteExpiresAt ? sliding : absoluteExpiresAt;
        return (new RefreshToken(userId, applicationId, RefreshTokenHasher.Hash(raw), familyId, now, expires, absoluteExpiresAt, ip, userAgent), raw);
    }
}
