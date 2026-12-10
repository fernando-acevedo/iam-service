using Iam.Application.Abstractions;
using Iam.Application.Common;
using Iam.Domain.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace Iam.Application.Users;

public sealed class CreateUser(UserManager<User> users, IIamDbContext db, PrivilegeGuard privileges, UserReader reader, TimeProvider time)
{
    public async Task<Result<UserDetail>> ExecuteAsync(CreateUserCommand command, CancellationToken ct = default)
    {
        var ids = command.RoleIds.Distinct().ToList();
        var roleNames = await db.Roles.AsNoTracking().Where(r => ids.Contains(r.Id)).Select(r => r.Name!).ToListAsync(ct);
        if (roleNames.Count != ids.Count)
        {
            return Error.Validation(new Dictionary<string, string[]> { ["roleIds"] = ["role_not_found"] });
        }

        if (await privileges.CheckRoleChangeAsync(command.ActorId, roleNames, [], ct) is { } escalation)
        {
            return escalation;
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

        var strategy = db.Database.CreateExecutionStrategy();
        var error = await strategy.ExecuteAsync(async () =>
        {
            await using var tx = await db.Database.BeginTransactionAsync(ct);
            var created = await users.CreateAsync(user, command.Password);
            if (!created.Succeeded)
            {
                await tx.RollbackAsync(ct);
                return UserGuards.FromIdentity(created);
            }

            if (roleNames.Count > 0)
            {
                var assigned = await users.AddToRolesAsync(user, roleNames);
                if (!assigned.Succeeded)
                {
                    await tx.RollbackAsync(ct);
                    return Error.Validation(new Dictionary<string, string[]> { ["roleIds"] = [.. assigned.Errors.Select(e => e.Code)] });
                }
            }

            await tx.CommitAsync(ct);
            return null;
        });

        return error is not null ? error : (await reader.GetDetailAsync(user.Id, ct))!;
    }
}
