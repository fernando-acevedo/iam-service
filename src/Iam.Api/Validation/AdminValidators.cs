using FluentValidation;
using Iam.Api.Contracts;

namespace Iam.Api.Validation;

public sealed class SaveRoleRequestValidator : AbstractValidator<SaveRoleRequest>
{
    public SaveRoleRequestValidator()
    {
        RuleFor(x => x.Name).NotEmpty().MaximumLength(256);
        RuleFor(x => x.Description).MaximumLength(500);
    }
}

public sealed class SetRolePermissionsRequestValidator : AbstractValidator<SetRolePermissionsRequest>
{
    public SetRolePermissionsRequestValidator()
    {
        RuleFor(x => x.PermissionIds).NotNull().Must(CreateUserRequestValidator.NoDuplicates).WithMessage("permissionIds must not contain duplicates.");
    }
}

public sealed class CreatePermissionRequestValidator : AbstractValidator<CreatePermissionRequest>
{
    public CreatePermissionRequestValidator()
    {
        RuleFor(x => x.ApplicationId).NotNull();
        RuleFor(x => x.Code).NotEmpty().MaximumLength(200);
        RuleFor(x => x.Description).MaximumLength(500);
        RuleFor(x => x.Group).MaximumLength(100);
    }
}

public sealed class CreateApplicationRequestValidator : AbstractValidator<CreateApplicationRequest>
{
    public CreateApplicationRequestValidator()
    {
        RuleFor(x => x.ClientId).NotEmpty().Matches("^[a-z][a-z0-9-]{1,49}$").WithMessage("clientId must be a slug (a-z, 0-9, '-'), 2-50 chars.");
        RuleFor(x => x.Name).NotEmpty().MaximumLength(200);
        RuleFor(x => x.Audience).NotEmpty().MaximumLength(200);
        RuleFor(x => x.AllowSelfRegistration).NotNull();
    }
}

public sealed class UpdateApplicationRequestValidator : AbstractValidator<UpdateApplicationRequest>
{
    public UpdateApplicationRequestValidator()
    {
        RuleFor(x => x.Name).NotEmpty().MaximumLength(200);
        RuleFor(x => x.Audience).NotEmpty().MaximumLength(200);
        RuleFor(x => x.AllowSelfRegistration).NotNull();
        RuleFor(x => x.IsActive).NotNull();
    }
}
