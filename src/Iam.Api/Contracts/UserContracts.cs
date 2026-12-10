namespace Iam.Api.Contracts;

public sealed record CreateUserRequest(string? Email, string? FirstName, string? LastName, string? Password, Guid[]? RoleIds);

public sealed record UpdateUserRequest(string? FirstName, string? LastName, bool? IsActive);

public sealed record SetUserRolesRequest(Guid[]? RoleIds);

public sealed record LockUserRequest(DateTimeOffset? Until);

public sealed record ListUsersRequest(int? Page, int? PageSize, string? Search, bool? IsActive, Guid? RoleId);
