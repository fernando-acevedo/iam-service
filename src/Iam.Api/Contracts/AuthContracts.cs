namespace Iam.Api.Contracts;

public sealed record RegisterRequest(string? Email, string? Password, string? FirstName, string? LastName, string? ClientId);

public sealed record RegisterResponse(Guid UserId);

public sealed record LoginRequest(string? Email, string? Password, string? ClientId);

public sealed record RefreshRequest(string? RefreshToken, string? ClientId);

public sealed record LogoutRequest(string? RefreshToken);

public sealed record ChangePasswordRequest(string? CurrentPassword, string? NewPassword);
