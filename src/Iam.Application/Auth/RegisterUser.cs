using Iam.Application.Abstractions;
using Iam.Application.Common;
using Iam.Domain.Entities;
using Microsoft.AspNetCore.Identity;
using Iam.Domain.Constants;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Iam.Application.Auth;

public sealed class RegisterUser(UserManager<User> users, IIamDbContext db, TimeProvider time, ILogger<RegisterUser> logger)
{
    public async Task<Result<RegisterUserResult>> ExecuteAsync(RegisterUserCommand command, CancellationToken ct = default)
    {
        var app = await db.ClientApplications.AsNoTracking().FirstOrDefaultAsync(a => a.ClientId == command.ClientId, ct);

        // Una app inexistente o inactiva se trata igual que una con auto-registro deshabilitado.
        if (app is null || !app.IsActive || !app.AllowSelfRegistration)
        {
            return Error.Forbidden("registration_disabled");
        }

        var user = new User
        {
            Id = Guid.NewGuid(),
            UserName = command.Email,
            Email = command.Email,
            FirstName = command.FirstName,
            LastName = command.LastName,
            IsActive = true,
            CreatedAt = time.GetUtcNow(),
        };

        string? roleName = null;
        if (app.DefaultRoleId is { } roleId)
        {
            roleName = await db.Roles.AsNoTracking().Where(r => r.Id == roleId).Select(r => r.Name).FirstOrDefaultAsync(ct);
            // Defensa en profundidad: nunca asignar por auto-registro un rol con permisos iam.* (ni SuperAdmin).
            var privileged = roleName == SystemRoles.SuperAdmin
                || await db.RolePermissions.AsNoTracking().AnyAsync(
                    rp => rp.RoleId == roleId && rp.Permission!.Application!.ClientId == KnownApplications.Iam, ct);
            if (privileged)
            {
                logger.LogError("Default role {RoleId} of application {ClientId} has iam.* permissions; it was not assigned on self-registration", roleId, app.ClientId);
                roleName = null;
            }
        }

        // Alta + rol por defecto atómicos; la execution strategy (EnableRetryOnFailure) exige envolver la transacción.
        var strategy = db.Database.CreateExecutionStrategy();
        return await strategy.ExecuteAsync(async () =>
        {
            await using var tx = await db.Database.BeginTransactionAsync(ct);

            var created = await users.CreateAsync(user, command.Password);
            if (!created.Succeeded)
            {
                await tx.RollbackAsync(ct);
                return Result<RegisterUserResult>.Failure(MapIdentityErrors(created));
            }

            if (roleName is not null)
            {
                var assigned = await users.AddToRoleAsync(user, roleName);
                if (!assigned.Succeeded)
                {
                    await tx.RollbackAsync(ct);
                    return Result<RegisterUserResult>.Failure(Error.Validation(new Dictionary<string, string[]>
                    {
                        ["role"] = [.. assigned.Errors.Select(e => e.Code)],
                    }));
                }
            }

            await tx.CommitAsync(ct);
            return Result<RegisterUserResult>.Success(new RegisterUserResult(user.Id));
        });
    }

    private static Error MapIdentityErrors(IdentityResult result)
    {
        if (result.Errors.Any(e => e.Code is nameof(IdentityErrorDescriber.DuplicateEmail) or nameof(IdentityErrorDescriber.DuplicateUserName)))
        {
            return Error.Conflict("email_already_registered");
        }

        var details = result.Errors
            .GroupBy(e => e.Code.StartsWith("Password", StringComparison.Ordinal) ? "password"
                : e.Code.Contains("Email", StringComparison.Ordinal) ? "email"
                : "user")
            .ToDictionary(g => g.Key, g => g.Select(e => e.Code).ToArray());
        return Error.Validation(details);
    }
}
