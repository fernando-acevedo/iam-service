using Iam.Domain.Constants;
using Iam.Domain.Entities;
using Shouldly;

namespace Iam.UnitTests;

public class PermissionTests
{
    private static readonly ClientApplication Inventory = new("inventory", "Inventory", "inventory-api", false, DateTimeOffset.UtcNow);

    [Theory]
    [InlineData("inventory.items.read")]
    [InlineData("inventory.read")]
    public void Create_accepts_valid_codes(string code)
    {
        var result = Permission.Create(Inventory, code, "d", "g", DateTimeOffset.UtcNow);

        result.IsSuccess.ShouldBeTrue();
        result.Value.Code.ShouldBe(code);
        result.Value.ApplicationId.ShouldBe(Inventory.Id);
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("inventory")]
    [InlineData("Inventory.items.read")]
    [InlineData("inventory.items.read.more")]
    [InlineData("inventory..read")]
    [InlineData("inventory.items.")]
    [InlineData("inventory.items read")]
    [InlineData("inventory.1items.read")]
    public void Create_rejects_invalid_format(string? code) =>
        Permission.Create(Inventory, code, null, null, DateTimeOffset.UtcNow).Error.ShouldBe(Permission.InvalidCodeFormat);

    [Theory]
    [InlineData("iam.users.read")]
    [InlineData("inventoryx.items.read")]
    public void Create_rejects_prefix_not_matching_client_id(string code) =>
        Permission.Create(Inventory, code, null, null, DateTimeOffset.UtcNow).Error.ShouldBe(Permission.CodePrefixMismatch);

    [Fact]
    public void Catalog_codes_are_valid_and_match_their_application() =>
        Permissions.Catalog.ShouldAllBe(d => Permission.ValidateCode(d.Code, d.ApplicationClientId).IsSuccess);
}
