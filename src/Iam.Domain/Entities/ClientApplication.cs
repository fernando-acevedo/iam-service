namespace Iam.Domain.Entities;

public class ClientApplication
{
    private ClientApplication() { }

    public ClientApplication(string clientId, string name, string audience, bool allowSelfRegistration, DateTimeOffset createdAt)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentException.ThrowIfNullOrWhiteSpace(audience);
        Id = Guid.NewGuid();
        ClientId = clientId;
        Name = name;
        Audience = audience;
        AllowSelfRegistration = allowSelfRegistration;
        IsActive = true;
        CreatedAt = createdAt;
    }

    public Guid Id { get; private set; }

    /// <summary>Slug único (p. ej. "inventory").</summary>
    public string ClientId { get; private set; } = string.Empty;

    public string Name { get; private set; } = string.Empty;

    /// <summary>Valor del claim "aud" de los tokens emitidos para esta aplicación.</summary>
    public string Audience { get; private set; } = string.Empty;

    public bool AllowSelfRegistration { get; private set; }
    public Guid? DefaultRoleId { get; private set; }
    public bool IsActive { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }

    public void Update(string name, string audience, bool allowSelfRegistration)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentException.ThrowIfNullOrWhiteSpace(audience);
        Name = name;
        Audience = audience;
        AllowSelfRegistration = allowSelfRegistration;
    }

    public void SetDefaultRole(Guid? roleId) => DefaultRoleId = roleId;

    public void Deactivate() => IsActive = false;

    public void Activate() => IsActive = true;
}
