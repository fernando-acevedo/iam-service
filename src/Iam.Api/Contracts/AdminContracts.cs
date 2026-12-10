namespace Iam.Api.Contracts;

public sealed record SaveRoleRequest(string? Name, string? Description);

public sealed record SetRolePermissionsRequest(Guid[]? PermissionIds);

public sealed record CreatePermissionRequest(Guid? ApplicationId, string? Code, string? Description, string? Group);

public sealed record CreateApplicationRequest(string? ClientId, string? Name, string? Audience, bool? AllowSelfRegistration, Guid? DefaultRoleId);

public sealed record UpdateApplicationRequest(string? Name, string? Audience, bool? AllowSelfRegistration, Guid? DefaultRoleId, bool? IsActive);
