namespace Sentinel.Security;

/// <summary>The overall strength verdict for an analysed password.</summary>
public enum Strength
{
    Critical,
    Weak,
    Fair,
    Strong,
    Excellent,
}

/// <summary>The immutable result of analysing a single password.</summary>
public sealed record PasswordReport(
    int Length,
    bool HasLower,
    bool HasUpper,
    bool HasDigit,
    bool HasSymbol,
    int PoolSize,
    double EntropyBits,
    string EstimatedCrackTime,
    bool IsCommon,
    int Score,
    Strength Strength);

/// <summary>
/// Scores password strength from character variety and information entropy -
/// the same factors a real password-strength meter relies on.
/// </summary>
public static class PasswordAnalyzer
{
    // Throughput of an offline attacker against a fast, unsalted hash.
    private const double GuessesPerSecond = 1e10;

    /// <summary>Analyses <paramref name="password"/> and returns a full report.</summary>
    public static PasswordReport Analyze(string password)
    {
        password ??= string.Empty;

        bool hasLower = password.Any(char.IsLower);
        bool hasUpper = password.Any(char.IsUpper);
        bool hasDigit = password.Any(char.IsDigit);
        bool hasSymbol = password.Any(c => !char.IsLetterOrDigit(c));

        int pool = 0;
        if (hasLower) pool += 26;
        if (hasUpper) pool += 26;
        if (hasDigit) pool += 10;
        if (hasSymbol) pool += 32;

        // Entropy (bits) = length x log2(size of the character pool).
        double entropy = password.Length == 0 || pool == 0
            ? 0.0
            : password.Length * Math.Log2(pool);

        bool isCommon = CommonPasswords.Contains(password);
        int score = ScoreFor(password.Length, entropy, isCommon);

        return new PasswordReport(
            Length: password.Length,
            HasLower: hasLower,
            HasUpper: hasUpper,
            HasDigit: hasDigit,
            HasSymbol: hasSymbol,
            PoolSize: pool,
            EntropyBits: Math.Round(entropy, 1),
            EstimatedCrackTime: CrackTime(entropy, isCommon),
            IsCommon: isCommon,
            Score: score,
            Strength: (Strength)score);
    }

    private static int ScoreFor(int length, double entropy, bool isCommon)
    {
        if (isCommon || length == 0) return 0;  // Critical
        if (entropy < 36) return 1;             // Weak
        if (entropy < 60) return 2;             // Fair
        if (entropy < 90) return 3;             // Strong
        return 4;                               // Excellent
    }

    private static string CrackTime(double entropy, bool isCommon)
    {
        if (isCommon) return "instantly (listed in public password dumps)";
        if (entropy <= 0) return "instantly";

        // On average an attacker only needs to try half of the keyspace.
        double seconds = Math.Pow(2, entropy) / 2 / GuessesPerSecond;
        return Humanize(seconds);
    }

    private static string Humanize(double seconds)
    {
        if (seconds < 1) return "less than a second";

        double minutes = seconds / 60;
        double hours = minutes / 60;
        double days = hours / 24;
        double years = days / 365.25;

        if (seconds < 60) return Format(seconds, "second");
        if (minutes < 60) return Format(minutes, "minute");
        if (hours < 24) return Format(hours, "hour");
        if (days < 365.25) return Format(days, "day");
        if (years < 1e6) return Format(years, "year");
        return "millions of years (effectively uncrackable)";
    }

    private static string Format(double value, string unit)
    {
        long rounded = (long)Math.Round(value);
        return $"about {rounded:N0} {unit}{(rounded == 1 ? "" : "s")}";
    }
}
