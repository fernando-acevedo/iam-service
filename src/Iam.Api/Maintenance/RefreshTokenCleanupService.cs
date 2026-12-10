using Iam.Api.Options;
using Iam.Application.Auth;
using Microsoft.Extensions.Options;

namespace Iam.Api.Maintenance;

/// <summary>
/// Borra periódicamente refresh tokens vencidos/revocados hace más de 7 días. Corre una vez al arrancar (App Service F1 se duerme)
/// sin bloquear el arranque, y luego cada <c>RefreshTokens:CleanupIntervalMinutes</c>. Tolera fallos: loguea y sigue.
/// </summary>
public sealed class RefreshTokenCleanupService(
    IServiceScopeFactory scopes,
    IOptions<RefreshTokenOptions> options,
    TimeProvider time,
    ILogger<RefreshTokenCleanupService> logger) : BackgroundService
{
    public static readonly TimeSpan Retention = TimeSpan.FromDays(7);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!options.Value.CleanupEnabled)
        {
            return;
        }

        // Cede el control para no bloquear el arranque del host.
        await Task.Yield();
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(options.Value.CleanupIntervalMinutes), time);
        do
        {
            await RunOnceAsync(stoppingToken);
        }
        while (await WaitAsync(timer, stoppingToken));
    }

    public async Task RunOnceAsync(CancellationToken ct)
    {
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var service = scope.ServiceProvider.GetRequiredService<IRefreshTokenService>();
            var deleted = await service.DeleteExpiredAsync(time.GetUtcNow() - Retention, ct);
            logger.LogInformation("Refresh token cleanup removed {Count} rows", deleted);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Refresh token cleanup failed");
        }
    }

    private static async Task<bool> WaitAsync(PeriodicTimer timer, CancellationToken ct)
    {
        try
        {
            return await timer.WaitForNextTickAsync(ct);
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }
}
