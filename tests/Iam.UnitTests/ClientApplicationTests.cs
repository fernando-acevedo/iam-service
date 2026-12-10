using Iam.Domain.Entities;
using Shouldly;

namespace Iam.UnitTests;

public class ClientApplicationTests
{
    [Fact]
    public void Constructor_sets_defaults()
    {
        var now = DateTimeOffset.UtcNow;
        var app = new ClientApplication("inventory", "Inventory", "inventory-api", false, now);

        app.Id.ShouldNotBe(Guid.Empty);
        app.IsActive.ShouldBeTrue();
        app.CreatedAt.ShouldBe(now);
    }

    [Theory]
    [InlineData("", "n", "a")]
    [InlineData("c", " ", "a")]
    [InlineData("c", "n", "")]
    public void Constructor_rejects_blank_values(string clientId, string name, string audience) =>
        Should.Throw<ArgumentException>(() => new ClientApplication(clientId, name, audience, false, DateTimeOffset.UtcNow));

    [Fact]
    public void Deactivate_and_Activate_toggle_state()
    {
        var app = new ClientApplication("c", "n", "a", false, DateTimeOffset.UtcNow);
        app.Deactivate();
        app.IsActive.ShouldBeFalse();
        app.Activate();
        app.IsActive.ShouldBeTrue();
    }
}
