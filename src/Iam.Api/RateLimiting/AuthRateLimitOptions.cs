using System.ComponentModel.DataAnnotations;

namespace Iam.Api.RateLimiting;

public sealed class AuthRateLimitOptions
{
    public const string SectionName = "RateLimiting:Auth";
    public const string PolicyName = "auth";

    [Range(1, int.MaxValue)]
    public int PermitLimit { get; init; } = 10;

    [Range(1, 86400)]
    public int WindowSeconds { get; init; } = 60;
}
