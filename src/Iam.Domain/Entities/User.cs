using Microsoft.AspNetCore.Identity;

namespace Iam.Domain.Entities;

public class User : IdentityUser<Guid>
{
    public string FirstName { get; set; } = string.Empty;
    public string LastName { get; set; } = string.Empty;
    public bool IsActive { get; set; } = true;
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? LastLoginAt { get; private set; }

    public void RecordLogin(DateTimeOffset at) => LastLoginAt = at;
}
