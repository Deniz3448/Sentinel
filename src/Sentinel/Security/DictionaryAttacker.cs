namespace Sentinel.Security;

/// <summary>The outcome of a dictionary attack against a password hash.</summary>
public sealed record CrackResult(bool Cracked, string? Password, int Attempts);

/// <summary>
/// Recovers a password from its SHA-256 hash by hashing candidate words until
/// one matches. This is exactly how attackers exploit weak, reused passwords
/// once a hashed credential database leaks - and why strong, unique passwords
/// matter.
/// </summary>
public static class DictionaryAttacker
{
    /// <summary>Attacks <paramref name="targetSha256"/> using a custom wordlist.</summary>
    public static CrackResult Crack(string targetSha256, IEnumerable<string> wordlist)
    {
        string target = (targetSha256 ?? string.Empty).Trim().ToLowerInvariant();
        int attempts = 0;

        foreach (string word in wordlist)
        {
            attempts++;
            if (HashService.Sha256Hex(word) == target)
            {
                return new CrackResult(Cracked: true, Password: word, Attempts: attempts);
            }
        }

        return new CrackResult(Cracked: false, Password: null, Attempts: attempts);
    }

    /// <summary>Attacks <paramref name="targetSha256"/> using the built-in common-password list.</summary>
    public static CrackResult Crack(string targetSha256) =>
        Crack(targetSha256, CommonPasswords.Top);
}
