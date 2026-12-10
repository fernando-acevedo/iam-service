using System.ComponentModel.DataAnnotations;
using Iam.Api.Options;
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
        Validate(new JwtOptions { Issuer = "iam" }).ShouldBeEmpty();

    [Fact]
    public void EmptyIssuer_IsInvalid() =>
        Validate(new JwtOptions()).ShouldContain(r => r.MemberNames.Contains(nameof(JwtOptions.Issuer)));

    [Theory]
    [InlineData(0)]
    [InlineData(1441)]
    public void AccessTokenMinutes_OutOfRange_IsInvalid(int value) =>
        Validate(new JwtOptions { Issuer = "iam", AccessTokenMinutes = value })
            .ShouldContain(r => r.MemberNames.Contains(nameof(JwtOptions.AccessTokenMinutes)));

    [Theory]
    [InlineData(0)]
    [InlineData(366)]
    public void RefreshTokenDays_OutOfRange_IsInvalid(int value) =>
        Validate(new JwtOptions { Issuer = "iam", RefreshTokenDays = value })
            .ShouldContain(r => r.MemberNames.Contains(nameof(JwtOptions.RefreshTokenDays)));

    [Theory]
    [InlineData(1)]
    [InlineData(365)]
    public void RefreshTokenAbsoluteDays_Boundaries_AreValid(int value) =>
        Validate(new JwtOptions { Issuer = "iam", RefreshTokenAbsoluteDays = value }).ShouldBeEmpty();
}
