using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Iam.Domain.Entities;
using Iam.Infrastructure.Persistence;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Iam.IntegrationTests;

/// <summary>Helpers para los tests de DB: llamadas a la API de auth y preparación de datos vía servicios del host.</summary>
public sealed class AuthApi(SqlServerApiFactory factory)
{
    public const string StrongPassword = "Str0ng-Passw0rd!";

    public HttpClient Client { get; } = factory.CreateClient();

    public static string UniqueEmail(string prefix = "user") => $"{prefix}-{Guid.NewGuid():N}@test.local";

    public Task<HttpResponseMessage> RegisterAsync(string? email, string? password, string clientId, string first = "Ada", string last = "Lovelace") =>
        Client.PostAsJsonAsync("/api/v1/auth/register",
            new { email, password, firstName = first, lastName = last, clientId }, TestContext.Current.CancellationToken);

    public Task<HttpResponseMessage> LoginAsync(string email, string password, string clientId = "iam") =>
        Client.PostAsJsonAsync("/api/v1/auth/login", new { email, password, clientId }, TestContext.Current.CancellationToken);

    public async Task<string> GetTokenAsync(string email, string password, string clientId = "iam")
    {
        var response = await LoginAsync(email, password, clientId);
        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.Current.CancellationToken);
        return body.GetProperty("accessToken").GetString()!;
    }

    public HttpClient AuthenticatedClient(string token)
    {
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }

    public Task<HttpResponseMessage> MeAsync(string? token)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/me");
        if (token is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        return Client.SendAsync(request, TestContext.Current.CancellationToken);
    }

    /// <summary>Habilita el auto-registro de una app (y opcionalmente su rol por defecto) directamente en la DB.</summary>
    public async Task<ClientApplication> CreateAppAsync(bool allowSelfRegistration = true, string? defaultRole = null, string? audience = null)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<IamDbContext>();
        var id = $"app-{Guid.NewGuid():N}";
        var app = new ClientApplication(id, id, audience ?? $"{id}-api", allowSelfRegistration, DateTimeOffset.UtcNow);
        if (defaultRole is not null)
        {
            var role = await db.Roles.FirstAsync(r => r.Name == defaultRole);
            app.SetDefaultRole(role.Id);
        }

        db.ClientApplications.Add(app);
        await db.SaveChangesAsync();
        return app;
    }

    public async Task EnableSelfRegistrationAsync(string clientId, string? defaultRole = null)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<IamDbContext>();
        var app = await db.ClientApplications.FirstAsync(a => a.ClientId == clientId);
        db.Entry(app).Property(a => a.AllowSelfRegistration).CurrentValue = true;
        await db.SaveChangesAsync();
    }

    public async Task DeactivateAppAsync(string clientId)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<IamDbContext>();
        var app = await db.ClientApplications.FirstAsync(a => a.ClientId == clientId);
        app.Deactivate();
        await db.SaveChangesAsync();
    }

    /// <summary>Crea un usuario directo con UserManager (sin pasar por la API).</summary>
    public async Task<User> CreateUserAsync(string? email = null, string password = StrongPassword, bool isActive = true, params string[] roles)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<User>>();
        email ??= UniqueEmail();
        var user = new User
        {
            Id = Guid.NewGuid(),
            UserName = email,
            Email = email,
            FirstName = "Test",
            LastName = "User",
            IsActive = isActive,
            CreatedAt = DateTimeOffset.UtcNow,
        };
        (await users.CreateAsync(user, password)).Succeeded.ShouldBeTrue();
        if (roles.Length > 0)
        {
            (await users.AddToRolesAsync(user, roles)).Succeeded.ShouldBeTrue();
        }

        return user;
    }

    /// <summary>
    /// Crea un rol custom (no SuperAdmin) con exactamente esos permisos y un usuario con ese rol; devuelve su cliente autenticado (app iam).
    /// </summary>
    public async Task<(User User, HttpClient Client)> CreateActorAsync(params string[] permissionCodes)
    {
        var roleName = "actor-" + Guid.NewGuid().ToString("N")[..12];
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<IamDbContext>();
            var role = new Role(roleName, null, false, DateTimeOffset.UtcNow);
            role.NormalizedName = roleName.ToUpperInvariant();
            db.Roles.Add(role);
            var permissionIds = await db.Permissions.Where(p => permissionCodes.Contains(p.Code)).Select(p => p.Id).ToListAsync();
            permissionIds.Count.ShouldBe(permissionCodes.Length);
            db.RolePermissions.AddRange(permissionIds.Select(id => new RolePermission(role.Id, id)));
            await db.SaveChangesAsync();
        }

        var user = await CreateUserAsync(roles: roleName);
        return (user, AuthenticatedClient(await GetTokenAsync(user.Email!, StrongPassword, "iam")));
    }

    public async Task<User> GetUserAsync(string email)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<User>>();
        return (await users.FindByEmailAsync(email))!;
    }
}
