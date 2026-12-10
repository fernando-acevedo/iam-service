namespace Iam.Domain.Common;

/// <summary>Resultado de una operación de dominio: valor o código de error estable (snake_case).</summary>
public sealed record DomainResult<T>
{
    private readonly T? _value;

    private DomainResult(T? value, string? error)
    {
        _value = value;
        Error = error;
    }

    public string? Error { get; }

    public bool IsSuccess => Error is null;

    public T Value => IsSuccess ? _value! : throw new InvalidOperationException("Result is a failure.");

    public static DomainResult<T> Success(T value) => new(value, null);

    public static DomainResult<T> Failure(string error) => new(default, error);
}
