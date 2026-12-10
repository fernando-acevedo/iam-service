namespace Iam.Application.Common;

public enum ErrorType
{
    Validation,
    Unauthorized,
    Forbidden,
    Conflict,
    NotFound,
}

/// <summary>Error esperado de un caso de uso. <see cref="Code"/> es estable y apto para clientes (snake_case).</summary>
public sealed record Error(ErrorType Type, string Code, IReadOnlyDictionary<string, string[]>? Details = null)
{
    public static Error Validation(IReadOnlyDictionary<string, string[]> details) => new(ErrorType.Validation, "validation_failed", details);

    public static Error Unauthorized(string code) => new(ErrorType.Unauthorized, code);

    public static Error Forbidden(string code) => new(ErrorType.Forbidden, code);

    public static Error Conflict(string code) => new(ErrorType.Conflict, code);

    public static Error NotFound(string code) => new(ErrorType.NotFound, code);
}

public sealed class Result<T>
{
    private readonly T? _value;
    private readonly Error? _error;

    private Result(T value) => _value = value;

    private Result(Error error) => _error = error;

    public bool IsSuccess => _error is null;

    public T Value => _error is null ? _value! : throw new InvalidOperationException("Result is a failure.");

    public Error Error => _error ?? throw new InvalidOperationException("Result is a success.");

    public static Result<T> Success(T value) => new(value);

    public static Result<T> Failure(Error error) => new(error);

    public static implicit operator Result<T>(T value) => Success(value);

    public static implicit operator Result<T>(Error error) => Failure(error);
}
