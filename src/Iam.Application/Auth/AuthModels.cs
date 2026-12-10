namespace Iam.Application.Auth;

public sealed record RegisterUserCommand(string Email, string Password, string FirstName, string LastName, string ClientId);

public sealed record RegisterUserResult(Guid UserId);

public sealed record LoginUserCommand(string Email, string Password, string ClientId);

public sealed record LoginUserResult(string AccessToken, DateTimeOffset AccessTokenExpiresAt, string TokenType);

public sealed record CurrentUser(Guid Id, string? Email, string Name, IReadOnlyList<string> Roles, IReadOnlyList<string> Permissions);
