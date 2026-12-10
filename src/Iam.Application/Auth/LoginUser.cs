using Iam.Application.Abstractions;
using Iam.Application.Common;
using Iam.Domain.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Iam.Application.Auth;

public sealed class LoginUser(
    UserManager<User> users,
    IIamDbContext db,
    IAccessTokenIssuer issuer,
    IPermissionResolver permissionResolver,
    IPasswordHasher<User> hasher,
    IRefreshTokenService refreshTokens,
    TimeProvider time,
    ILogger<LoginUser> logger)
{
    private const int MaxAccessFailedAttempts = 5;

    public const string InvalidCredentials = "invalid_credentials";
    public const string TokenType = "Bearer";

    // Hash falso para igualar tiempos cuando no hay usuario válido (evita enumeración por latencia).
    private static readonly Lazy<(User User, string Hash)> Dummy = new(() =>
    {
        var user = new User();
        return (user, new PasswordHasher<User>().HashPassword(user, Guid.NewGuid().ToString("N")));
    });

    public async Task<Result<LoginUserResult>> ExecuteAsync(LoginUserCommand command, CancellationToken ct = default)
    {
        var app = await db.ClientApplications.AsNoTracking().FirstOrDefaultAsync(a => a.ClientId == command.ClientId, ct);
        var user = await users.FindByEmailAsync(command.Email);

        if (app is null || !app.IsActive || user is null || !user.IsActive || await users.IsLockedOutAsync(user))
        {
            SpendHashTime(command.Password);
            return Error.Unauthorized(InvalidCredentials);
        }

        if (!await users.CheckPasswordAsync(user, command.Password))
        {
            await RegisterFailureAsync(user);
            return Error.Unauthorized(InvalidCredentials);
        }

        var reset = await users.ResetAccessFailedCountAsync(user);
        if (!reset.Succeeded)
        {
            logger.LogWarning("Could not reset access failed count for user {UserId}: {Errors}", user.Id, Codes(reset));
            return Error.Unauthorized(InvalidCredentials);
        }

        user.RecordLogin(time.GetUtcNow());
        var updated = await users.UpdateAsync(user);
        if (!updated.Succeeded)
        {
            logger.LogWarning("Could not record login for user {UserId}: {Errors}", user.Id, Codes(updated));
            return Error.Unauthorized(InvalidCredentials);
        }

        var roles = (await users.GetRolesAsync(user)).ToArray();
        var token = issuer.Issue(user, roles, app, await permissionResolver.GetPermissionsAsync(user.Id, app.Id, ct));
        var refresh = await refreshTokens.IssueAsync(user, app, command.Ip, command.UserAgent, ct: ct);
        return new LoginUserResult(token.Token, token.ExpiresAt, refresh.Token, refresh.ExpiresAt, TokenType);
    }

    // Ante un conflicto de concurrencia recarga el usuario y reintenta, para que el lockout no se esquive con requests paralelas.
    private async Task RegisterFailureAsync(User user)
    {
        for (var attempt = 1; attempt <= MaxAccessFailedAttempts; attempt++)
        {
            var result = await users.AccessFailedAsync(user);
            if (result.Succeeded)
            {
                return;
            }

            if (!result.Errors.Any(e => e.Code == nameof(IdentityErrorDescriber.ConcurrencyFailure)))
            {
                logger.LogWarning("Could not register failed login for user {UserId}: {Errors}", user.Id, Codes(result));
                return;
            }

            // El usuario está trackeado: se recargan los valores de la DB (contador y lockout actuales) antes de reintentar.
            await db.Entry(user).ReloadAsync();
        }

        logger.LogWarning("Could not register failed login for user {UserId} after {Attempts} concurrency retries", user.Id, MaxAccessFailedAttempts);
    }

    private static string Codes(IdentityResult result) => string.Join(", ", result.Errors.Select(e => e.Code));

    private void SpendHashTime(string password) =>
        hasher.VerifyHashedPassword(Dummy.Value.User, Dummy.Value.Hash, password);
}
