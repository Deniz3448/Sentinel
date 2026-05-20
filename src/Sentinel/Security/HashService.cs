using System.Security.Cryptography;
using System.Text;

namespace Sentinel.Security;

/// <summary>
/// Computes cryptographic hashes of text. Hashing is the foundation of how
/// passwords are stored and how file integrity is verified.
/// </summary>
public static class HashService
{
    /// <summary>Returns the SHA-256 digest of <paramref name="text"/> as lowercase hex.</summary>
    public static string Sha256Hex(string text)
    {
        byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(text));
        return Convert.ToHexString(digest).ToLowerInvariant();
    }

    /// <summary>
    /// Returns the MD5 digest of <paramref name="text"/> as lowercase hex.
    /// MD5 is included for demonstration only - it is cryptographically broken
    /// and must never be used to store passwords.
    /// </summary>
    public static string Md5Hex(string text)
    {
        byte[] digest = MD5.HashData(Encoding.UTF8.GetBytes(text));
        return Convert.ToHexString(digest).ToLowerInvariant();
    }
}
