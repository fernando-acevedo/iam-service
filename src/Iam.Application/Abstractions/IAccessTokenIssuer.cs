using Iam.Domain.Entities;

namespace Iam.Application.Abstractions;

public sealed record AccessToken(string Token, DateTimeOffset ExpiresAt);

public interface IAccessTokenIssuer
{
    AccessToken Issue(User user, IReadOnlyCollection<string> roles, ClientApplication app, IReadOnlyCollection<string> permissions);
}
