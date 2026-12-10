using System.ComponentModel.DataAnnotations;
using Iam.Application.Options;
using Shouldly;

namespace Iam.UnitTests;

public class JwtOptionsTests
{
    private static List<ValidationResult> Validate(JwtOptions options)
    {
        var results = new List<ValidationResult>();
        Validator.TryValidateObject(options, new ValidationContext(options), results, validateAllProperties: true);
        return results;
    }

    [Fact]
    public void Defaults_WithIssuer_AreValid() =>
        Validate(new JwtOptions { Issuer = "https://iam.test" }).ShouldBeEmpty();

    [Fact]
    public void EmptyIssuer_IsInvalid() =>
        Validate(new JwtOptions()).ShouldContain(r => r.MemberNames.Contains(nameof(JwtOptions.Issuer)));

    [Theory]
    [InlineData("iam-service")]
    [InlineData("/relative")]
    [InlineData("ftp://iam.test")]
    public void IssuerNotAbsoluteHttpUrl_IsInvalid(string issuer) =>
        Validate(new JwtOptions { Issuer = issuer }).ShouldContain(r => r.MemberNames.Contains(nameof(JwtOptions.Issuer)));

    [Theory]
    [InlineData("http://localhost:5095")]
    [InlineData("https://iam.example.com/")]
    public void IssuerAbsoluteHttpUrl_IsValid(string issuer) =>
        Validate(new JwtOptions { Issuer = issuer }).ShouldBeEmpty();

    [Theory]
    [InlineData(0)]
    [InlineData(1441)]
    public void AccessTokenMinutes_OutOfRange_IsInvalid(int value) =>
        Validate(new JwtOptions { Issuer = "https://iam.test", AccessTokenMinutes = value })
            .ShouldContain(r => r.MemberNames.Contains(nameof(JwtOptions.AccessTokenMinutes)));

    [Theory]
    [InlineData(0)]
    [InlineData(366)]
    public void RefreshTokenDays_OutOfRange_IsInvalid(int value) =>
        Validate(new JwtOptions { Issuer = "https://iam.test", RefreshTokenDays = value })
            .ShouldContain(r => r.MemberNames.Contains(nameof(JwtOptions.RefreshTokenDays)));

    [Theory]
    [InlineData(1)]
    [InlineData(365)]
    public void RefreshTokenAbsoluteDays_Boundaries_AreValid(int value) =>
        Validate(new JwtOptions { Issuer = "https://iam.test", RefreshTokenAbsoluteDays = value }).ShouldBeEmpty();

    [Theory]
    [InlineData(-1)]
    [InlineData(121)]
    public void RefreshTokenReuseGraceSeconds_OutOfRange_IsInvalid(int value) =>
        Validate(new JwtOptions { Issuer = "https://iam.test", RefreshTokenReuseGraceSeconds = value })
            .ShouldContain(r => r.MemberNames.Contains(nameof(JwtOptions.RefreshTokenReuseGraceSeconds)));

    [Theory]
    [InlineData(0)]
    [InlineData(120)]
    public void RefreshTokenReuseGraceSeconds_Boundaries_AreValid(int value) =>
        Validate(new JwtOptions { Issuer = "https://iam.test", RefreshTokenReuseGraceSeconds = value }).ShouldBeEmpty();
}
