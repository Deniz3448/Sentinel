namespace Sentinel.Security;

/// <summary>
/// A small built-in list of the most common leaked passwords. It is used both
/// to flag weak choices during analysis and as the wordlist for the
/// <see cref="DictionaryAttacker"/>.
/// </summary>
public static class CommonPasswords
{
    /// <summary>The fifty most frequently leaked passwords, most common first.</summary>
    public static readonly IReadOnlyList<string> Top = new[]
    {
        "123456", "password", "123456789", "12345678", "12345",
        "qwerty", "abc123", "111111", "123123", "1234567",
        "dragon", "iloveyou", "admin", "letmein", "monkey",
        "sunshine", "princess", "football", "welcome", "login",
        "passw0rd", "master", "hello", "shadow", "superman",
        "qwerty123", "trustno1", "baseball", "1q2w3e4r", "000000",
        "zaq12wsx", "password1", "qazwsx", "michael", "ashley",
        "654321", "starwars", "121212", "flower", "hottie",
        "loveme", "whatever", "freedom", "batman", "ninja",
        "azerty", "soccer", "killer", "computer", "summer",
    };

    /// <summary>True if <paramref name="password"/> appears in the list (case-insensitive).</summary>
    public static bool Contains(string password) =>
        Top.Contains(password, StringComparer.OrdinalIgnoreCase);
}
