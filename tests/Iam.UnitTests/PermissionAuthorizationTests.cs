using System.Security.Claims;
using Iam.Authorization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;
using Shouldly;

namespace Iam.UnitTests;

public class PermissionAuthorizationTests
{
    private static PermissionPolicyProvider NewProvider() => new(new DefaultAuthorizationPolicyProvider(Options.Create(new AuthorizationOptions())));

    [Fact]
    public async Task Provider_BuildsPolicyForPermPrefix_AndCaches()
    {
        var provider = NewProvider();

        var first = await provider.GetPolicyAsync("perm:x");
        var second = await provider.GetPolicyAsync("perm:x");

        first.ShouldNotBeNull();
        second.ShouldBeSameAs(first);
        first.Requirements.OfType<PermissionRequirement>().Single().Permission.ShouldBe("x");
        first.Requirements.ShouldContain(r => r is Microsoft.AspNetCore.Authorization.Infrastructure.DenyAnonymousAuthorizationRequirement);
    }

    [Fact]
    public async Task Provider_DelegatesOthers()
    {
        var provider = NewProvider();

        (await provider.GetPolicyAsync("unknown")).ShouldBeNull();
        (await provider.GetDefaultPolicyAsync()).ShouldNotBeNull();
        (await provider.GetFallbackPolicyAsync()).ShouldBeNull();
    }

    [Fact]
    public async Task AddPermissionAuthorization_WrapsPreviouslyRegisteredProvider()
    {
        var custom = new CustomProvider();
        var services = new Microsoft.Extensions.DependencyInjection.ServiceCollection();
        Microsoft.Extensions.DependencyInjection.ServiceCollectionServiceExtensions.AddSingleton<IAuthorizationPolicyProvider>(services, custom);
        PermissionAuthorizationExtensions.AddPermissionAuthorization(services);
        PermissionAuthorizationExtensions.AddPermissionAuthorization(services);
        using var sp = Microsoft.Extensions.DependencyInjection.ServiceCollectionContainerBuilderExtensions.BuildServiceProvider(services);

        var provider = (IAuthorizationPolicyProvider)sp.GetService(typeof(IAuthorizationPolicyProvider))!;

        provider.ShouldBeOfType<PermissionPolicyProvider>();
        (await provider.GetPolicyAsync("perm:x")).ShouldNotBeNull();
        (await provider.GetPolicyAsync("custom-policy")).ShouldNotBeNull();
        custom.Asked.ShouldBe(["custom-policy"]);
    }

    private sealed class CustomProvider : IAuthorizationPolicyProvider
    {
        public List<string> Asked { get; } = [];

        public Task<AuthorizationPolicy> GetDefaultPolicyAsync() => Task.FromResult(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());

        public Task<AuthorizationPolicy?> GetFallbackPolicyAsync() => Task.FromResult<AuthorizationPolicy?>(null);

        public Task<AuthorizationPolicy?> GetPolicyAsync(string policyName)
        {
            Asked.Add(policyName);
            return Task.FromResult<AuthorizationPolicy?>(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
        }
    }

    [Fact]
    public void Attribute_SetsPolicy() => new HasPermissionAttribute("a.b").Policy.ShouldBe("perm:a.b");

    private static async Task<bool> Evaluate(string required, params Claim[] claims)
    {
        var requirement = new PermissionRequirement(required);
        var ctx = new AuthorizationHandlerContext([requirement], new ClaimsPrincipal(new ClaimsIdentity(claims, "t")), null);
        await new PermissionAuthorizationHandler().HandleAsync(ctx);
        return ctx.HasSucceeded;
    }

    [Fact]
    public async Task Handler_ExactMatch_Succeeds() =>
        (await Evaluate("a.read", new Claim("perm", "b"), new Claim("perm", "a.read"))).ShouldBeTrue();

    [Theory]
    [InlineData("perm", "A.READ")]
    [InlineData("perm", "a.*")]
    [InlineData("perm", "a.read2")]
    [InlineData("permission", "a.read")]
    public async Task Handler_NoMatch_DoesNotSucceed(string type, string value) =>
        (await Evaluate("a.read", new Claim(type, value))).ShouldBeFalse();
}
