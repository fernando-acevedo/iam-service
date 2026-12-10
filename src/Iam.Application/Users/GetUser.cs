using Iam.Application.Common;

namespace Iam.Application.Users;

public sealed class GetUser(UserReader reader)
{
    public async Task<Result<UserDetail>> ExecuteAsync(Guid id, CancellationToken ct = default) =>
        await reader.GetDetailAsync(id, ct) is { } detail ? detail : Error.NotFound(UserGuards.UserNotFound);
}
