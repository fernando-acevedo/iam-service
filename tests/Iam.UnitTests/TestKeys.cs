using System.Security.Cryptography;
using Iam.Application.Options;

namespace Iam.UnitTests;

internal static class TestKeys
{
    public static string NewPem(int bits = 2048)
    {
        using var rsa = RSA.Create(bits);
        return rsa.ExportPkcs8PrivateKeyPem();
    }

    public static SigningKeyOptions Key(string kid, bool active, int bits = 2048) =>
        new() { Kid = kid, Active = active, PrivateKeyPem = NewPem(bits) };
}
