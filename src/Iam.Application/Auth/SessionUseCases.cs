using Iam.Application.Abstractions;
using Iam.Application.Common;
using Iam.Application.Users;
using Iam.Domain.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace Iam.Application.Auth;

/// <summary>Sesión (familia de refresh tokens) activa de un usuario. No expone hashes.</summary>
public sealed record UserSession(
    Guid FamilyId,
    string ApplicationClientId,
    DateTimeOffset CreatedAt,
    DateTimeOffset LastIssuedAt,
    DateTimeOffset ExpiresAt,
    DateTimeOffset AbsoluteExpiresAt,
    string? CreatedByIp,
    string? UserAgent);

public sealed class LogoutAll(UserManager<User> users, SessionRevoker revoker)
{
    public async Task<Result<bool>> ExecuteAsync(Guid userId, CancellationToken ct = default)
    {
        var user = await users.FindByIdAsync(userId.ToString());
        if (user is null)
        {
            return Error.Unauthorized("invalid_token");
        }

        // Revoca los refresh tokens, rota el stamp e invalida la caché de sesión: el access token vigente deja de servir.
        await revoker.RevokeAsync(user, RefreshTokenRevocationReason.LogoutAll);
        return true;
    }
}

public sealed class ChangePassword(UserManager<User> users, SessionRevoker revoker, IRefreshTokenService refreshTokens)
{
    public const string PasswordMismatch = "PasswordMismatch";

    public async Task<Result<bool>> ExecuteAsync(Guid userId, string currentPassword, string newPassword, CancellationToken ct = default)
    {
        var user = await users.FindByIdAsync(userId.ToString());
        if (user is null || !user.IsActive)
        {
            return Error.Unauthorized("invalid_token");
        }

        var mismatch = Error.Validation(new Dictionary<string, string[]> { ["currentPassword"] = [PasswordMismatch] });
        // Cambio de password + revocación + nuevo stamp atómicos, bajo el lock del usuario (mismo orden que la rotación).
        return await refreshTokens.RunUnderUserLockAsync<Result<bool>>(userId, async () =>
        {
            // Bloqueado: misma respuesta genérica que password incorrecta, sin validar la password.
            if (await users.IsLockedOutAsync(user))
            {
                return mismatch;
            }

            if (!await users.CheckPasswordAsync(user, currentPassword))
            {
                // Cuenta como intento fallido (lockout), igual que en el login.
                await users.AccessFailedAsync(user);
                return mismatch;
            }

            var result = await users.ChangePasswordAsync(user, currentPassword, newPassword);
            if (!result.Succeeded)
            {
                return UserGuards.FromIdentity(result);
            }

            await users.ResetAccessFailedCountAsync(user);
            await revoker.RevokeAsync(user, RefreshTokenRevocationReason.PasswordChanged);
            return true;
        }, ct);
    }
}

public sealed class ListUserSessions(IIamDbContext db, TimeProvider time)
{
    public async Task<Result<IReadOnlyList<UserSession>>> ExecuteAsync(Guid userId, CancellationToken ct = default)
    {
        if (!await db.Users.AnyAsync(u => u.Id == userId, ct))
        {
            return Error.NotFound(UserGuards.UserNotFound);
        }

        var now = time.GetUtcNow();
        var active = await db.RefreshTokens.AsNoTracking()
            .Where(t => t.UserId == userId && t.RevokedAt == null && t.ExpiresAt > now && t.AbsoluteExpiresAt > now)
            .ToListAsync(ct);
        var familyIds = active.Select(t => t.FamilyId).Distinct().ToList();
        var created = await db.RefreshTokens.AsNoTracking()
            .Where(t => familyIds.Contains(t.FamilyId))
            .GroupBy(t => t.FamilyId)
            .Select(g => new { FamilyId = g.Key, CreatedAt = g.Min(t => t.CreatedAt) })
            .ToDictionaryAsync(x => x.FamilyId, x => x.CreatedAt, ct);
        var appIds = active.Select(t => t.ApplicationId).Distinct().ToList();
        var clients = await db.ClientApplications.AsNoTracking().Where(a => appIds.Contains(a.Id)).ToDictionaryAsync(a => a.Id, a => a.ClientId, ct);

        IReadOnlyList<UserSession> sessions = active
            .GroupBy(t => t.FamilyId)
            .Select(g => g.OrderByDescending(t => t.CreatedAt).First())
            .Select(t => new UserSession(
                t.FamilyId, clients.GetValueOrDefault(t.ApplicationId, string.Empty), created[t.FamilyId], t.CreatedAt,
                t.ExpiresAt, t.AbsoluteExpiresAt, t.CreatedByIp, t.UserAgent))
            .OrderByDescending(s => s.LastIssuedAt)
            .ToList();
        return Result<IReadOnlyList<UserSession>>.Success(sessions);
    }
}

public sealed class RevokeUserSession(IIamDbContext db, IRefreshTokenService refreshTokens)
{
    public const string SessionNotFound = "session_not_found";

    public async Task<Result<bool>> ExecuteAsync(Guid userId, Guid familyId, CancellationToken ct = default)
    {
        if (!await db.RefreshTokens.AnyAsync(t => t.UserId == userId && t.FamilyId == familyId, ct))
        {
            return Error.NotFound(SessionNotFound);
        }

        await refreshTokens.RevokeFamilyAsync(familyId, RefreshTokenRevocationReason.Admin, ct);
        return true;
    }
}
