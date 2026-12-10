using FluentValidation;
using Iam.Api.Contracts;

namespace Iam.Api.Validation;

public sealed class CreateUserRequestValidator : AbstractValidator<CreateUserRequest>
{
    public CreateUserRequestValidator()
    {
        RuleFor(x => x.Email).NotEmpty().MaximumLength(100).EmailAddress();
        RuleFor(x => x.FirstName).NotEmpty().MaximumLength(100);
        RuleFor(x => x.LastName).NotEmpty().MaximumLength(100);
        RuleFor(x => x.Password).NotEmpty().MaximumLength(256);
        RuleFor(x => x.RoleIds).NotNull().Must(NoDuplicates).WithMessage("roleIds must not contain duplicates.");
    }

    internal static bool NoDuplicates(Guid[]? ids) => ids is null || ids.Distinct().Count() == ids.Length;
}

public sealed class UpdateUserRequestValidator : AbstractValidator<UpdateUserRequest>
{
    public UpdateUserRequestValidator()
    {
        RuleFor(x => x.FirstName).NotEmpty().MaximumLength(100);
        RuleFor(x => x.LastName).NotEmpty().MaximumLength(100);
        RuleFor(x => x.IsActive).NotNull();
    }
}

public sealed class SetUserRolesRequestValidator : AbstractValidator<SetUserRolesRequest>
{
    public SetUserRolesRequestValidator()
    {
        RuleFor(x => x.RoleIds).NotNull().Must(CreateUserRequestValidator.NoDuplicates).WithMessage("roleIds must not contain duplicates.");
    }
}

public sealed class LockUserRequestValidator : AbstractValidator<LockUserRequest>
{
    public LockUserRequestValidator(TimeProvider time)
    {
        RuleFor(x => x.Until).Must(u => u!.Value > time.GetUtcNow()).When(x => x.Until is not null).WithMessage("until must be in the future.");
    }
}

public sealed class ListUsersRequestValidator : AbstractValidator<ListUsersRequest>
{
    public ListUsersRequestValidator()
    {
        RuleFor(x => x.Page).GreaterThanOrEqualTo(1).When(x => x.Page is not null);
        RuleFor(x => x.PageSize).InclusiveBetween(1, 100).When(x => x.PageSize is not null);
        RuleFor(x => x.Search).MaximumLength(100);
    }
}
