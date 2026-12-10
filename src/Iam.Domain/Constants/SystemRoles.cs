namespace Iam.Domain.Constants;

public static class SystemRoles
{
    public const string SuperAdmin = "SuperAdmin";
    public const string InventoryManager = "InventoryManager";
    public const string InventoryViewer = "InventoryViewer";

    public static readonly IReadOnlyList<string> All = [SuperAdmin, InventoryManager, InventoryViewer];
}
