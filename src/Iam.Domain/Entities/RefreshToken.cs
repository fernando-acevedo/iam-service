namespace Iam.Domain.Entities;

public enum RefreshTokenRevocationReason
{
    Rotated,
    Logout,
    LogoutAll,
    ReuseDetected,
    PasswordChanged,
    UserDisabled,
    RolesChanged,
    Admin,
}

/// <summary>Refresh token opaco. Solo se persiste el hash SHA-256 del valor entregado al cliente.</summary>
public class RefreshToken
{
    public const int UserAgentMaxLength = 512;
    public const int IpMaxLength = 45;

    private RefreshToken() { }

    public RefreshToken(
        Guid userId,
        Guid applicationId,
        string tokenHash,
        Guid familyId,
        DateTimeOffset createdAt,
        DateTimeOffset expiresAt,
        DateTimeOffset absoluteExpiresAt,
        string? createdByIp,
        string? userAgent)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tokenHash);
        Id = Guid.NewGuid();
        UserId = userId;
        ApplicationId = applicationId;
        TokenHash = tokenHash;
        FamilyId = familyId;
        CreatedAt = createdAt;
        ExpiresAt = expiresAt;
        AbsoluteExpiresAt = absoluteExpiresAt;
        CreatedByIp = Truncate(createdByIp, IpMaxLength);
        UserAgent = Truncate(userAgent, UserAgentMaxLength);
    }

    public Guid Id { get; private set; }
    public Guid UserId { get; private set; }
    public Guid ApplicationId { get; private set; }
    public string TokenHash { get; private set; } = string.Empty;
    public Guid FamilyId { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }

    /// <summary>Vencimiento por inactividad (sliding); nunca supera <see cref="AbsoluteExpiresAt"/>.</summary>
    public DateTimeOffset ExpiresAt { get; private set; }

    /// <summary>Máximo absoluto de la familia: se hereda en cada rotación y nunca se extiende.</summary>
    public DateTimeOffset AbsoluteExpiresAt { get; private set; }

    public DateTimeOffset? RevokedAt { get; private set; }
    public RefreshTokenRevocationReason? RevokedReason { get; private set; }
    public Guid? ReplacedByTokenId { get; private set; }
    public string? CreatedByIp { get; private set; }
    public string? UserAgent { get; private set; }
    public byte[] RowVersion { get; private set; } = [];

    public bool IsActive(DateTimeOffset now) => RevokedAt is null && now < ExpiresAt && now < AbsoluteExpiresAt;

    /// <summary>Revoca el token. Si ya estaba revocado no hace nada (conserva la razón original).</summary>
    public void Revoke(RefreshTokenRevocationReason reason, DateTimeOffset now, Guid? replacedBy = null)
    {
        if (RevokedAt is not null)
        {
            return;
        }

        RevokedAt = now;
        RevokedReason = reason;
        ReplacedByTokenId = replacedBy;
    }

    private static string? Truncate(string? value, int max) =>
        value is null || value.Length <= max ? value : value[..max];
}
