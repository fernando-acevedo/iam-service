using Iam.Application.Auth;
using Iam.Domain.Entities;
using Shouldly;

namespace Iam.UnitTests;

public class RefreshTokenTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);

    private static RefreshToken Create(DateTimeOffset? expires = null, DateTimeOffset? absolute = null, string? userAgent = null) =>
        new(Guid.NewGuid(), Guid.NewGuid(), "HASH", Guid.NewGuid(), Now, expires ?? Now.AddDays(14), absolute ?? Now.AddDays(30), "1.2.3.4", userAgent);

    [Fact]
    public void IsActive_FreshToken_IsTrue() => Create().IsActive(Now.AddMinutes(1)).ShouldBeTrue();

    [Fact]
    public void IsActive_PastSlidingExpiry_IsFalse() => Create().IsActive(Now.AddDays(14)).ShouldBeFalse();

    [Fact]
    public void IsActive_PastAbsoluteExpiry_IsFalse() =>
        Create(expires: Now.AddDays(40), absolute: Now.AddDays(30)).IsActive(Now.AddDays(31)).ShouldBeFalse();

    [Fact]
    public void Revoke_SetsFields_AndMakesInactive()
    {
        var token = Create();
        var child = Guid.NewGuid();

        token.Revoke(RefreshTokenRevocationReason.Rotated, Now.AddMinutes(1), child);

        token.RevokedAt.ShouldBe(Now.AddMinutes(1));
        token.RevokedReason.ShouldBe(RefreshTokenRevocationReason.Rotated);
        token.ReplacedByTokenId.ShouldBe(child);
        token.IsActive(Now.AddMinutes(2)).ShouldBeFalse();
    }

    [Fact]
    public void Revoke_Twice_KeepsFirstReason()
    {
        var token = Create();
        token.Revoke(RefreshTokenRevocationReason.Logout, Now);
        token.Revoke(RefreshTokenRevocationReason.Admin, Now.AddHours(1));

        token.RevokedReason.ShouldBe(RefreshTokenRevocationReason.Logout);
        token.RevokedAt.ShouldBe(Now);
    }

    [Fact]
    public void UserAgent_IsTruncatedTo512() => Create(userAgent: new string('a', 600)).UserAgent!.Length.ShouldBe(512);

    [Fact]
    public void Hash_IsDeterministicSha256Hex()
    {
        RefreshTokenHasher.Hash("abc").ShouldBe("BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD");
        RefreshTokenHasher.Hash("abc").ShouldBe(RefreshTokenHasher.Hash("abc"));
    }

    [Fact]
    public void Generate_Is256BitBase64Url_AndUnique()
    {
        var a = RefreshTokenHasher.Generate();
        a.Length.ShouldBe(43);
        a.ShouldMatch("^[A-Za-z0-9_-]+$");
        a.ShouldNotBe(RefreshTokenHasher.Generate());
    }
}
