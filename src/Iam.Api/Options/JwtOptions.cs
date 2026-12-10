using System.ComponentModel.DataAnnotations;

namespace Iam.Api.Options;

public sealed class JwtOptions
{
    public const string SectionName = "Jwt";

    [Required]
    public string Issuer { get; init; } = string.Empty;

    [Range(1, 1440)]
    public int AccessTokenMinutes { get; init; } = 15;

    [Range(1, 365)]
    public int RefreshTokenDays { get; init; } = 14;

    [Range(1, 365)]
    public int RefreshTokenAbsoluteDays { get; init; } = 30;
}
