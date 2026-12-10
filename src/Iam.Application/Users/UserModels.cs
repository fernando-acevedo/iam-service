namespace Iam.Application.Users;

public sealed record RoleRef(Guid Id, string Name);

public sealed record UserSummary(
    Guid Id,
    string Email,
    string FirstName,
    string LastName,
    bool IsActive,
    bool IsLockedOut,
    IReadOnlyList<string> Roles,
    DateTimeOffset CreatedAt,
    DateTimeOffset? LastLoginAt);

public sealed record UserDetail(
    Guid Id,
    string Email,
    string FirstName,
    string LastName,
    bool IsActive,
    bool IsLockedOut,
    IReadOnlyList<RoleRef> Roles,
    DateTimeOffset CreatedAt,
    DateTimeOffset? LastLoginAt);

public sealed record PagedResult<T>(IReadOnlyList<T> Items, int Page, int PageSize, int TotalCount);

public sealed record ListUsersQuery(int Page, int PageSize, string? Search, bool? IsActive, Guid? RoleId);

public sealed record CreateUserCommand(Guid ActorId, string Email, string FirstName, string LastName, string Password, IReadOnlyList<Guid> RoleIds);

public sealed record UpdateUserCommand(Guid UserId, Guid ActorId, string FirstName, string LastName, bool IsActive);
