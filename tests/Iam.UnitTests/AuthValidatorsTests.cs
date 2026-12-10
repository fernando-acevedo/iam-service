using FluentValidation.TestHelper;
using Iam.Api.Contracts;
using Iam.Api.Validation;

namespace Iam.UnitTests;

public class AuthValidatorsTests
{
    private readonly RegisterRequestValidator _register = new();
    private readonly LoginRequestValidator _login = new();

    private static RegisterRequest ValidRegister() => new("ana@iam.local", "a-long-password", "Ana", "Perez", "inventory");

    [Fact]
    public void Register_Valid_Passes() => _register.TestValidate(ValidRegister()).ShouldNotHaveAnyValidationErrors();

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-an-email")]
    public void Register_InvalidEmail_Fails(string? email) =>
        _register.TestValidate(ValidRegister() with { Email = email }).ShouldHaveValidationErrorFor(x => x.Email);

    [Fact]
    public void Register_NamesLongerThan100_Fail()
    {
        var result = _register.TestValidate(ValidRegister() with { FirstName = new string('a', 101), LastName = new string('b', 101) });
        result.ShouldHaveValidationErrorFor(x => x.FirstName);
        result.ShouldHaveValidationErrorFor(x => x.LastName);
    }

    [Fact]
    public void Register_MissingPasswordAndClientId_Fail()
    {
        var result = _register.TestValidate(ValidRegister() with { Password = null, ClientId = "" });
        result.ShouldHaveValidationErrorFor(x => x.Password);
        result.ShouldHaveValidationErrorFor(x => x.ClientId);
    }

    [Fact]
    public void Login_Valid_Passes() =>
        _login.TestValidate(new LoginRequest("ana@iam.local", "x", "iam")).ShouldNotHaveAnyValidationErrors();

    [Fact]
    public void Login_Empty_FailsOnAllFields()
    {
        var result = _login.TestValidate(new LoginRequest(null, null, null));
        result.ShouldHaveValidationErrorFor(x => x.Email);
        result.ShouldHaveValidationErrorFor(x => x.Password);
        result.ShouldHaveValidationErrorFor(x => x.ClientId);
    }
}
