namespace Iam.Domain.Constants;

public sealed record PermissionDefinition(string ApplicationClientId, string Code, string Description, string Group);

/// <summary>Catálogo de permisos conocidos (se siembra en la DB al arrancar).</summary>
public static class Permissions
{
    public static class Iam
    {
        public const string UsersRead = "iam.users.read";
        public const string UsersManage = "iam.users.manage";
        public const string RolesManage = "iam.roles.manage";
        public const string PermissionsManage = "iam.permissions.manage";
        public const string ApplicationsManage = "iam.applications.manage";
        public const string AuditRead = "iam.audit.read";
    }

    public static class Inventory
    {
        public const string ItemsRead = "inventory.items.read";
        public const string ItemsWrite = "inventory.items.write";
        public const string ItemsDelete = "inventory.items.delete";
        public const string StockAdjust = "inventory.stock.adjust";
        public const string ReportsRead = "inventory.reports.read";
    }

    public static readonly IReadOnlyList<PermissionDefinition> Catalog =
    [
        new(KnownApplications.Iam, Iam.UsersRead, "Ver usuarios", "Usuarios"),
        new(KnownApplications.Iam, Iam.UsersManage, "Gestionar usuarios", "Usuarios"),
        new(KnownApplications.Iam, Iam.RolesManage, "Gestionar roles", "Roles"),
        new(KnownApplications.Iam, Iam.PermissionsManage, "Gestionar permisos", "Permisos"),
        new(KnownApplications.Iam, Iam.ApplicationsManage, "Gestionar aplicaciones", "Aplicaciones"),
        new(KnownApplications.Iam, Iam.AuditRead, "Ver auditoría", "Auditoría"),
        new(KnownApplications.Inventory, Inventory.ItemsRead, "Ver artículos", "Artículos"),
        new(KnownApplications.Inventory, Inventory.ItemsWrite, "Crear y editar artículos", "Artículos"),
        new(KnownApplications.Inventory, Inventory.ItemsDelete, "Eliminar artículos", "Artículos"),
        new(KnownApplications.Inventory, Inventory.StockAdjust, "Ajustar stock", "Stock"),
        new(KnownApplications.Inventory, Inventory.ReportsRead, "Ver reportes", "Reportes"),
    ];

    /// <summary>Permisos que cada rol de sistema debe tener como mínimo.</summary>
    public static IReadOnlyList<string> ForRole(string roleName) => roleName switch
    {
        SystemRoles.SuperAdmin => Codes(KnownApplications.Iam),
        SystemRoles.InventoryManager => Codes(KnownApplications.Inventory),
        SystemRoles.InventoryViewer => [Inventory.ItemsRead, Inventory.ReportsRead],
        _ => [],
    };

    private static string[] Codes(string clientId) =>
        Catalog.Where(p => p.ApplicationClientId == clientId).Select(p => p.Code).ToArray();
}
