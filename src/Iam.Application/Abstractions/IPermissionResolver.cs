namespace Iam.Application.Abstractions;

public interface IPermissionResolver
{
    /// <summary>Códigos distintos, ordenados, de los permisos del usuario (vía sus roles) para la aplicación.</summary>
    Task<IReadOnlyList<string>> GetPermissionsAsync(Guid userId, Guid applicationId, CancellationToken ct = default);

    /// <summary>Códigos distintos, ordenados, de los permisos efectivos del usuario en TODAS las aplicaciones.</summary>
    Task<IReadOnlyList<string>> GetAllPermissionsAsync(Guid userId, CancellationToken ct = default);
}
