using System.Security.Cryptography;

namespace Sentinel.Security;

/// <summary>
/// Generates strong passwords using a cryptographically secure random number
/// generator. Visually ambiguous characters (l, 1, I, O, 0) are excluded so
/// the result is safe to read aloud or copy by hand.
/// </summary>
public static class PasswordGenerator
{
    private const string Lower = "abcdefghijkmnpqrstuvwxyz";
    private const string Upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    private const string Digits = "23456789";
    private const string Symbols = "!@#$%^&*-_=+?";

    /// <summary>Smallest password length the generator will produce.</summary>
    public const int MinLength = 8;

    /// <summary>Largest password length the generator will produce.</summary>
    public const int MaxLength = 128;

    /// <summary>
    /// Creates a random password of <paramref name="length"/> characters,
    /// guaranteed to contain at least one lowercase letter, one uppercase
    /// letter, one digit and one symbol.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">
    /// Thrown when <paramref name="length"/> is outside the supported range.
    /// </exception>
    public static string Generate(int length = 16)
    {
        if (length < MinLength || length > MaxLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(length),
                $"Length must be between {MinLength} and {MaxLength}.");
        }

        string all = Lower + Upper + Digits + Symbols;
        char[] result = new char[length];

        // Seed one character from each class so every requirement is met...
        result[0] = Pick(Lower);
        result[1] = Pick(Upper);
        result[2] = Pick(Digits);
        result[3] = Pick(Symbols);
        for (int i = 4; i < length; i++)
        {
            result[i] = Pick(all);
        }

        // ...then shuffle so the seeded characters are not always at the front.
        Shuffle(result);
        return new string(result);
    }

    private static char Pick(string set) => set[RandomNumberGenerator.GetInt32(set.Length)];

    /// <summary>Fisher-Yates shuffle driven by a cryptographic RNG.</summary>
    private static void Shuffle(char[] chars)
    {
        for (int i = chars.Length - 1; i > 0; i--)
        {
            int j = RandomNumberGenerator.GetInt32(i + 1);
            (chars[i], chars[j]) = (chars[j], chars[i]);
        }
    }
}
