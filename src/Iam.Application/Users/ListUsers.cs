using Iam.Application.Abstractions;
using Iam.Application.Common;
using Microsoft.EntityFrameworkCore;

namespace Iam.Application.Users;

public sealed class ListUsers(IIamDbContext db, TimeProvider time)
{
    private const string LikeEscape = "\\";

    private static string EscapeLike(string value) => value
        .Replace("\\", "\\\\", StringComparison.Ordinal)
        .Replace("%", "\\%", StringComparison.Ordinal)
        .Replace("_", "\\_", StringComparison.Ordinal)
        .Replace("[", "\\[", StringComparison.Ordinal);

    public async Task<Result<PagedResult<UserSummary>>> ExecuteAsync(ListUsersQuery q, CancellationToken ct = default)
    {
        var now = time.GetUtcNow();
        var query = db.Users.AsNoTracking();

        if (!string.IsNullOrWhiteSpace(q.Search))
        {
            var pattern = $"%{EscapeLike(q.Search.Trim())}%";
            query = query.Where(u => EF.Functions.Like(u.Email!, pattern, LikeEscape)
                || EF.Functions.Like(u.FirstName, pattern, LikeEscape)
                || EF.Functions.Like(u.LastName, pattern, LikeEscape));
        }

        if (q.IsActive is { } active)
        {
            query = query.Where(u => u.IsActive == active);
        }

        if (q.RoleId is { } roleId)
        {
            query = query.Where(u => db.UserRoles.Any(ur => ur.UserId == u.Id && ur.RoleId == roleId));
        }

        var total = await query.CountAsync(ct);
        var rows = await query
            .OrderBy(u => u.Email).ThenBy(u => u.Id)
            .Skip((q.Page - 1) * q.PageSize).Take(q.PageSize)
            .Select(u => new
            {
                u.Id,
                u.Email,
                u.FirstName,
                u.LastName,
                u.IsActive,
                Locked = u.LockoutEnd != null && u.LockoutEnd > now,
                u.CreatedAt,
                u.LastLoginAt,
            })
            .ToListAsync(ct);

        var ids = rows.Select(r => r.Id).ToList();
        var roleRows = await (from ur in db.UserRoles
                              join r in db.Roles on ur.RoleId equals r.Id
                              where ids.Contains(ur.UserId)
                              select new { ur.UserId, r.Name }).ToListAsync(ct);
        var byUser = roleRows.GroupBy(x => x.UserId).ToDictionary(g => g.Key, g => (IReadOnlyList<string>)[.. g.Select(x => x.Name!).Order()]);

        var items = rows.Select(r => new UserSummary(
            r.Id, r.Email ?? string.Empty, r.FirstName, r.LastName, r.IsActive, r.Locked,
            byUser.GetValueOrDefault(r.Id, []), r.CreatedAt, r.LastLoginAt)).ToList();
        return new PagedResult<UserSummary>(items, q.Page, q.PageSize, total);
    }
}
