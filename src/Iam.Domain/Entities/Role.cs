using Microsoft.AspNetCore.Identity;

namespace Iam.Domain.Entities;

public class Role : IdentityRole<Guid>
{
    public Role() { }

    public Role(string name, string? description, bool isSystem, DateTimeOffset createdAt)
        : base(name)
    {
        Id = Guid.NewGuid();
        Description = description;
        IsSystem = isSystem;
        CreatedAt = createdAt;
    }

    public string? Description { get; set; }

    /// <summary>Los roles de sistema no se pueden borrar ni renombrar.</summary>
    public bool IsSystem { get; set; }

    public DateTimeOffset CreatedAt { get; set; }
}
