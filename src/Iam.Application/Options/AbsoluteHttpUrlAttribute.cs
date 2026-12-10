using System.ComponentModel.DataAnnotations;

namespace Iam.Application.Options;

/// <summary>Valida que el valor sea una URI absoluta http/https.</summary>
[AttributeUsage(AttributeTargets.Property)]
public sealed class AbsoluteHttpUrlAttribute : ValidationAttribute
{
    public AbsoluteHttpUrlAttribute() : base("{0} must be an absolute http or https URL.") { }

    public override bool IsValid(object? value) =>
        value is string s && Uri.TryCreate(s, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https";
}
