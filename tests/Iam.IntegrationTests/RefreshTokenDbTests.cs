using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Iam.Application.Auth;
using Iam.Domain.Entities;
using Iam.Infrastructure.Persistence;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Iam.IntegrationTests;

/// <summary>
/// Refresh tokens contra SQL Server. Todavía no hay endpoint de refresh: se ejercita IRefreshTokenService desde un scope del host.
/// Los vencimientos y la ventana de gracia se simulan editando las filas (no se reemplaza el TimeProvider del host compartido,
/// para no afectar a los demás tests que comparan contra el reloj real).
/// </summary>
[Collection("db")]
public class RefreshTokenDbTests(SqlServerApiFactory factory)
{
    private const string Client = "inventory";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private readonly AuthApi _api = new(factory);

    [DbFact]
    public async Task Login_ReturnsRefreshToken_AndOnlyHashIsStored()
    {
        var user = await _api.CreateUserAsync();
        var response = await _api.LoginAsync(user.Email!, AuthApi.StrongPassword, Client);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(Ct);
        var raw = body.GetProperty("refreshToken").GetString()!;
        body.GetProperty("refreshTokenExpiresAt").GetDateTimeOffset().ShouldBe(DateTimeOffset.UtcNow.AddDays(14), TimeSpan.FromMinutes(2));

        raw.Length.ShouldBeGreaterThanOrEqualTo(43);
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<IamDbContext>();
        var rows = await db.RefreshTokens.AsNoTracking().Where(t => t.UserId == user.Id).ToListAsync(Ct);
        var row = rows.ShouldHaveSingleItem();
        row.TokenHash.ShouldBe(RefreshTokenHasher.Hash(raw));
        row.AbsoluteExpiresAt.ShouldBe(DateTimeOffset.UtcNow.AddDays(30), TimeSpan.FromMinutes(2));
        new[] { row.TokenHash, row.CreatedByIp, row.UserAgent }.ShouldNotContain(raw);
        (await db.Database.SqlQueryRaw<int>(
            "SELECT COUNT(*) AS [Value] FROM iam.RefreshTokens WHERE TokenHash = {0} OR CreatedByIp = {0} OR UserAgent = {0}", raw)
            .SingleAsync(Ct)).ShouldBe(0);
    }

    [DbFact]
    public async Task Rotate_Active_IssuesChild_InSameFamily_WithInheritedAbsoluteExpiry()
    {
        var (user, raw) = await LoginAsync();
        var result = await RotateAsync(raw);

        result.IsSuccess.ShouldBeTrue();
        result.Value.RefreshToken.ShouldNotBe(raw);
        result.Value.AccessToken.ShouldNotBeNullOrEmpty();
        result.Value.TokenType.ShouldBe("Bearer");
        var rows = await RowsAsync(user.Id);
        rows.Count.ShouldBe(2);
        var old = rows.Single(r => r.TokenHash == RefreshTokenHasher.Hash(raw));
        var child = rows.Single(r => r.TokenHash == RefreshTokenHasher.Hash(result.Value.RefreshToken));
        old.RevokedReason.ShouldBe(RefreshTokenRevocationReason.Rotated);
        old.ReplacedByTokenId.ShouldBe(child.Id);
        child.FamilyId.ShouldBe(old.FamilyId);
        child.AbsoluteExpiresAt.ShouldBe(old.AbsoluteExpiresAt);
        child.RevokedAt.ShouldBeNull();
    }

    [DbFact]
    public async Task Rotate_NearAbsoluteExpiry_ClampsChildAndNeverExtends()
    {
        var (user, raw) = await LoginAsync();
        var absolute = DateTimeOffset.UtcNow.AddDays(1);
        await UpdateRowsAsync(user.Id, s => s.SetProperty(t => t.AbsoluteExpiresAt, absolute));

        var result = await RotateAsync(raw);

        result.IsSuccess.ShouldBeTrue();
        result.Value.RefreshTokenExpiresAt.ShouldBe(absolute, TimeSpan.FromMilliseconds(1));
        var child = (await RowsAsync(user.Id)).Single(r => r.RevokedAt is null);
        child.AbsoluteExpiresAt.ShouldBe(absolute, TimeSpan.FromMilliseconds(1));
        child.ExpiresAt.ShouldBe(absolute, TimeSpan.FromMilliseconds(1));
    }

    [DbFact]
    public async Task Rotate_UnknownToken_WrongClient_OrInactiveApp_Returns401()
    {
        var (_, raw) = await LoginAsync();
        Invalid(await RotateAsync("no-such-token")).ShouldBeTrue();
        Invalid(await RotateAsync(raw, "iam")).ShouldBeTrue();

        var app = await _api.CreateAppAsync();
        var user = await _api.CreateUserAsync();
        var login = await (await _api.LoginAsync(user.Email!, AuthApi.StrongPassword, app.ClientId)).Content.ReadFromJsonAsync<JsonElement>(Ct);
        await _api.DeactivateAppAsync(app.ClientId);
        Invalid(await RotateAsync(login.GetProperty("refreshToken").GetString()!, app.ClientId)).ShouldBeTrue();
    }

    [DbFact]
    public async Task Rotate_AlreadyRotatedWithinGrace_Returns409_AndKeepsFamily()
    {
        var (user, raw) = await LoginAsync();
        var first = await RotateAsync(raw);

        var second = await RotateAsync(raw);

        second.IsSuccess.ShouldBeFalse();
        second.Error.Code.ShouldBe("refresh_token_already_rotated");
        second.Error.Type.ShouldBe(Iam.Application.Common.ErrorType.Conflict);
        var rows = await RowsAsync(user.Id);
        rows.Count.ShouldBe(2);
        rows.Single(r => r.RevokedAt is null).TokenHash.ShouldBe(RefreshTokenHasher.Hash(first.Value.RefreshToken));
    }

    [DbFact]
    public async Task Rotate_ReusedOutsideGrace_RevokesFamily()
    {
        var (user, raw) = await LoginAsync();
        var first = await RotateAsync(raw);
        await UpdateRowsAsync(user.Id, s => s.SetProperty(t => t.RevokedAt, DateTimeOffset.UtcNow.AddMinutes(-5)), onlyRevoked: true);

        var reuse = await RotateAsync(raw);

        Invalid(reuse).ShouldBeTrue();
        var rows = await RowsAsync(user.Id);
        rows.ShouldAllBe(r => r.RevokedAt != null);
        rows.Single(r => r.TokenHash == RefreshTokenHasher.Hash(first.Value.RefreshToken)).RevokedReason.ShouldBe(RefreshTokenRevocationReason.ReuseDetected);
        Invalid(await RotateAsync(first.Value.RefreshToken)).ShouldBeTrue();
    }

    [DbFact]
    public async Task Rotate_TokenRevokedForOtherReason_IsInvalid_WithoutReuseRevocation()
    {
        var (user, raw) = await LoginAsync();
        var child = await RotateAsync(raw);
        await UpdateRowsAsync(user.Id, s => s.SetProperty(t => t.RevokedAt, DateTimeOffset.UtcNow.AddMinutes(-5)), onlyRevoked: true);
        await UpdateRowsAsync(user.Id, s => s.SetProperty(t => t.RevokedReason, RefreshTokenRevocationReason.Logout), onlyRevoked: true);

        Invalid(await RotateAsync(raw)).ShouldBeTrue();

        // No es reuso: el hijo activo de la familia no se toca.
        var rows = await RowsAsync(user.Id);
        rows.ShouldNotContain(r => r.RevokedReason == RefreshTokenRevocationReason.ReuseDetected);
        rows.Single(r => r.TokenHash == RefreshTokenHasher.Hash(child.Value.RefreshToken)).RevokedAt.ShouldBeNull();
    }

    [DbFact]
    public async Task Rotate_LockedOutUser_Returns401_WithoutRevoking_AndWorksAfterLockout()
    {
        var (user, raw) = await LoginAsync();
        await SetLockoutAsync(user.Id, DateTimeOffset.UtcNow.AddMinutes(10));

        Invalid(await RotateAsync(raw)).ShouldBeTrue();
        (await RowsAsync(user.Id)).Single().RevokedAt.ShouldBeNull();

        await SetLockoutAsync(user.Id, null);
        (await RotateAsync(raw)).IsSuccess.ShouldBeTrue();
    }

    [DbFact]
    public async Task DeleteExpired_LiveFamily_KeepsOldRotatedRow_AndReuseStillRevokesFamily()
    {
        var (user, raw) = await LoginAsync();
        var first = await RotateAsync(raw);
        var old = DateTimeOffset.UtcNow.AddDays(-10);
        await UpdateRowsAsync(user.Id, s => s.SetProperty(t => t.RevokedAt, old).SetProperty(t => t.ExpiresAt, old).SetProperty(t => t.AbsoluteExpiresAt, old), onlyRevoked: true);

        await using (var scope = factory.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<IRefreshTokenService>().DeleteExpiredAsync(DateTimeOffset.UtcNow.AddDays(-7), Ct);
        }

        (await RowsAsync(user.Id)).Count.ShouldBe(2);
        Invalid(await RotateAsync(raw)).ShouldBeTrue();
        (await RowsAsync(user.Id)).Single(r => r.TokenHash == RefreshTokenHasher.Hash(first.Value.RefreshToken))
            .RevokedReason.ShouldBe(RefreshTokenRevocationReason.ReuseDetected);
    }

    [DbFact]
    public async Task Rotate_ConcurrentWithLogoutAll_NeverLeavesActiveToken()
    {
        for (var i = 0; i < 20; i++)
        {
            var (user, raw) = await LoginAsync();
            var rotate = Task.Run(() => RotateAsync(raw), Ct);
            var logoutAll = Task.Run(async () =>
            {
                await using var scope = factory.Services.CreateAsyncScope();
                await scope.ServiceProvider.GetRequiredService<IRefreshTokenService>()
                    .RevokeAllForUserAsync(user.Id, RefreshTokenRevocationReason.LogoutAll, Ct);
            }, Ct);
            await Task.WhenAll(rotate, logoutAll);

            (await RowsAsync(user.Id)).ShouldAllBe(r => r.RevokedAt != null);
        }
    }

    [DbFact]
    public async Task Rotate_Expired_Returns401()
    {
        var (user, raw) = await LoginAsync();
        await UpdateRowsAsync(user.Id, s => s.SetProperty(t => t.ExpiresAt, DateTimeOffset.UtcNow.AddMinutes(-1)));
        Invalid(await RotateAsync(raw)).ShouldBeTrue();

        var (user2, raw2) = await LoginAsync();
        await UpdateRowsAsync(user2.Id, s => s.SetProperty(t => t.AbsoluteExpiresAt, DateTimeOffset.UtcNow.AddMinutes(-1)));
        Invalid(await RotateAsync(raw2)).ShouldBeTrue();
    }

    [DbFact]
    public async Task Rotate_InactiveUser_RevokesFamily()
    {
        var (user, raw) = await LoginAsync();
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<User>>();
            var tracked = (await users.FindByIdAsync(user.Id.ToString()))!;
            tracked.IsActive = false;
            (await users.UpdateAsync(tracked)).Succeeded.ShouldBeTrue();
        }

        Invalid(await RotateAsync(raw)).ShouldBeTrue();
        (await RowsAsync(user.Id)).Single().RevokedReason.ShouldBe(RefreshTokenRevocationReason.UserDisabled);
    }

    [DbFact]
    public async Task Rotate_Concurrent_ExactlyOneSucceeds_OtherGets409_FamilyIntact()
    {
        var (user, raw) = await LoginAsync();

        var results = await Task.WhenAll(Enumerable.Range(0, 2).Select(_ => Task.Run(() => RotateAsync(raw), Ct)));

        results.Count(r => r.IsSuccess).ShouldBe(1);
        var loser = results.Single(r => !r.IsSuccess);
        loser.Error.Code.ShouldBe("refresh_token_already_rotated");
        var rows = await RowsAsync(user.Id);
        rows.Count.ShouldBe(2);
        rows.Count(r => r.RevokedAt is null).ShouldBe(1);
        rows.ShouldNotContain(r => r.RevokedReason == RefreshTokenRevocationReason.ReuseDetected);
    }

    [DbFact]
    public async Task AdminDeactivate_RevokesRefreshTokens()
    {
        var (user, raw) = await LoginAsync();
        var admin = _api.AuthenticatedClient(await _api.GetTokenAsync(SqlServerApiFactory.AdminEmail, SqlServerApiFactory.AdminPassword, "iam"));

        (await admin.DeleteAsync($"/api/v1/users/{user.Id}", Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);

        var row = (await RowsAsync(user.Id)).Single();
        row.RevokedReason.ShouldBe(RefreshTokenRevocationReason.UserDisabled);
        Invalid(await RotateAsync(raw)).ShouldBeTrue();
    }

    [DbFact]
    public async Task Revoke_IsIdempotent_AndDeleteExpiredRemovesOldRows()
    {
        var (user, raw) = await LoginAsync();
        await RevokeAsync("unknown-token", RefreshTokenRevocationReason.Logout);
        await RevokeAsync(raw, RefreshTokenRevocationReason.Logout);
        await RevokeAsync(raw, RefreshTokenRevocationReason.Logout);
        (await RowsAsync(user.Id)).Single().RevokedReason.ShouldBe(RefreshTokenRevocationReason.Logout);

        var old = DateTimeOffset.UtcNow.AddDays(-8);
        await UpdateRowsAsync(user.Id, s => s.SetProperty(t => t.RevokedAt, old).SetProperty(t => t.ExpiresAt, old).SetProperty(t => t.AbsoluteExpiresAt, old));
        await using var scope = factory.Services.CreateAsyncScope();
        (await scope.ServiceProvider.GetRequiredService<IRefreshTokenService>().DeleteExpiredAsync(DateTimeOffset.UtcNow.AddDays(-7), Ct))
            .ShouldBeGreaterThanOrEqualTo(1);
        (await RowsAsync(user.Id)).ShouldBeEmpty();
    }

    private static bool Invalid(Iam.Application.Common.Result<LoginUserResult> r) =>
        !r.IsSuccess && r.Error.Code == "invalid_refresh_token" && r.Error.Type == Iam.Application.Common.ErrorType.Unauthorized;

    private async Task<(User User, string Raw)> LoginAsync()
    {
        var user = await _api.CreateUserAsync();
        var response = await _api.LoginAsync(user.Email!, AuthApi.StrongPassword, Client);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(Ct);
        return (user, body.GetProperty("refreshToken").GetString()!);
    }

    private async Task<Iam.Application.Common.Result<LoginUserResult>> RotateAsync(string raw, string clientId = Client)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<IRefreshTokenService>().RotateAsync(raw, clientId, "10.0.0.1", "tests", Ct);
    }

    private async Task RevokeAsync(string raw, RefreshTokenRevocationReason reason)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        await scope.ServiceProvider.GetRequiredService<IRefreshTokenService>().RevokeAsync(raw, reason, Ct);
    }

    private async Task SetLockoutAsync(Guid userId, DateTimeOffset? end)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<User>>();
        var u = (await users.FindByIdAsync(userId.ToString()))!;
        (await users.SetLockoutEndDateAsync(u, end)).Succeeded.ShouldBeTrue();
    }

    private async Task<List<RefreshToken>> RowsAsync(Guid userId)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<IamDbContext>();
        return await db.RefreshTokens.AsNoTracking().Where(t => t.UserId == userId).ToListAsync(Ct);
    }

    private async Task UpdateRowsAsync(
        Guid userId,
        Action<Microsoft.EntityFrameworkCore.Query.UpdateSettersBuilder<RefreshToken>> set,
        bool onlyRevoked = false)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<IamDbContext>();
        await db.RefreshTokens.Where(t => t.UserId == userId && (!onlyRevoked || t.RevokedAt != null))
            .ExecuteUpdateAsync(set, Ct);
    }
}
