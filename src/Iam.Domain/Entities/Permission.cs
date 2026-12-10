using System.Text.RegularExpressions;
using Iam.Domain.Common;

namespace Iam.Domain.Entities;

public sealed partial class Permission
{
    public const string InvalidCodeFormat = "permission_code_invalid_format";
    public const string CodePrefixMismatch = "permission_code_prefix_mismatch";

    private Permission() { }

    public Guid Id { get; private set; }
    public Guid ApplicationId { get; private set; }

    /// <summary>Código único global: <c>{app}.{recurso}.{acción}</c> o <c>{app}.{acción}</c>, en minúsculas.</summary>
    public string Code { get; private set; } = string.Empty;

    public string? Description { get; private set; }
    public string? Group { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }

    public ClientApplication? Application { get; private set; }

    public static bool IsValidCode(string? code) => !string.IsNullOrEmpty(code) && CodeRegex().IsMatch(code);

    /// <summary>Valida formato y que el prefijo coincida con el ClientId de la aplicación.</summary>
    public static DomainResult<string> ValidateCode(string? code, string clientId)
    {
        if (!IsValidCode(code))
        {
            return DomainResult<string>.Failure(InvalidCodeFormat);
        }

        return code!.StartsWith(clientId + ".", StringComparison.Ordinal)
            ? DomainResult<string>.Success(code)
            : DomainResult<string>.Failure(CodePrefixMismatch);
    }

    public static DomainResult<Permission> Create(ClientApplication application, string? code, string? description, string? group, DateTimeOffset createdAt)
    {
        ArgumentNullException.ThrowIfNull(application);
        var validation = ValidateCode(code, application.ClientId);
        if (!validation.IsSuccess)
        {
            return DomainResult<Permission>.Failure(validation.Error!);
        }

        return DomainResult<Permission>.Success(new Permission
        {
            Id = Guid.NewGuid(),
            ApplicationId = application.Id,
            Code = validation.Value,
            Description = description,
            Group = group,
            CreatedAt = createdAt,
        });
    }

    [GeneratedRegex(@"^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*){1,2}$", RegexOptions.CultureInvariant)]
    private static partial Regex CodeRegex();
}
