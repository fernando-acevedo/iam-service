using System.ComponentModel.DataAnnotations;

namespace Iam.Api.Options;

public sealed class RefreshTokenOptions
{
    public const string SectionName = "RefreshTokens";

    public bool CleanupEnabled { get; init; } = true;

    [Range(1, 10080)]
    public int CleanupIntervalMinutes { get; init; } = 60;
}
