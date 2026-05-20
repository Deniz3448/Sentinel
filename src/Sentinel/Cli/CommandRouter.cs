using Sentinel.Security;

namespace Sentinel.Cli;

/// <summary>Parses command-line arguments and runs the matching tool.</summary>
public static class CommandRouter
{
    /// <summary>CLI entry point. Returns the process exit code.</summary>
    public static int Run(string[] args)
    {
        if (args.Length == 0 || args[0] is "help" or "-h" or "--help")
        {
            PrintUsage();
            return 0;
        }

        string command = args[0].ToLowerInvariant();
        string[] rest = args.Skip(1).ToArray();

        try
        {
            return command switch
            {
                "analyze" => Analyze(rest),
                "generate" => Generate(rest),
                "hash" => Hash(rest),
                "crack" => Crack(rest),
                _ => Unknown(command),
            };
        }
        catch (Exception ex)
        {
            ConsoleStyle.WriteLine($"error: {ex.Message}", ConsoleColor.Red);
            return 1;
        }
    }

    private static int Analyze(string[] args)
    {
        if (args.Length == 0)
            return Usage("analyze <password>");

        PasswordReport report = PasswordAnalyzer.Analyze(string.Join(' ', args));

        ConsoleStyle.Header("PASSWORD ANALYSIS");
        Console.WriteLine($"  length        : {report.Length}");
        Console.WriteLine($"  character set : {DescribeClasses(report)}");
        Console.WriteLine($"  search pool   : {report.PoolSize} symbols");
        Console.WriteLine($"  entropy       : {report.EntropyBits} bits");
        Console.WriteLine($"  est. crack    : {report.EstimatedCrackTime}");
        if (report.IsCommon)
        {
            ConsoleStyle.WriteLine(
                "  WARNING       : found in public leaked-password lists!", ConsoleColor.Red);
        }

        Console.Write("  verdict       : ");
        ConsoleStyle.WriteLine($"{report.Strength} ({report.Score}/4)", ColorFor(report.Score));
        return 0;
    }

    private static int Generate(string[] args)
    {
        int length = 16;
        if (args.Length > 0 && !int.TryParse(args[0], out length))
            return Usage("generate [length]   (length must be a whole number)");

        string password = PasswordGenerator.Generate(length);
        PasswordReport report = PasswordAnalyzer.Analyze(password);

        ConsoleStyle.Header("GENERATED PASSWORD");
        ConsoleStyle.WriteLine($"  {password}", ConsoleColor.Green);
        Console.WriteLine($"  {report.EntropyBits} bits of entropy  -  verdict: {report.Strength}");
        return 0;
    }

    private static int Hash(string[] args)
    {
        if (args.Length == 0)
            return Usage("hash <text>");

        string text = string.Join(' ', args);
        ConsoleStyle.Header("HASH DIGEST");
        Console.WriteLine($"  input   : {text}");
        Console.WriteLine($"  SHA-256 : {HashService.Sha256Hex(text)}");
        Console.WriteLine($"  MD5     : {HashService.Md5Hex(text)}");
        ConsoleStyle.WriteLine(
            "  note    : production systems must also salt password hashes.",
            ConsoleColor.DarkGray);
        return 0;
    }

    private static int Crack(string[] args)
    {
        if (args.Length == 0)
            return Usage("crack <sha256-hash>");

        ConsoleStyle.Header("DICTIONARY ATTACK");
        Console.WriteLine($"  target   : {args[0]}");
        Console.WriteLine($"  wordlist : {CommonPasswords.Top.Count} common passwords");

        CrackResult result = DictionaryAttacker.Crack(args[0]);
        if (result.Cracked)
        {
            string guesses = result.Attempts == 1 ? "guess" : "guesses";
            ConsoleStyle.WriteLine(
                $"  CRACKED  : \"{result.Password}\"  (after {result.Attempts} {guesses})",
                ConsoleColor.Red);
            ConsoleStyle.WriteLine(
                "  verdict  : unsafe - this password appears in public wordlists.",
                ConsoleColor.Red);
        }
        else
        {
            ConsoleStyle.WriteLine(
                $"  verdict  : not found in the {result.Attempts}-word common list.",
                ConsoleColor.Green);
        }
        return 0;
    }

    private static string DescribeClasses(PasswordReport report)
    {
        List<string> parts = new();
        if (report.HasLower) parts.Add("lowercase");
        if (report.HasUpper) parts.Add("uppercase");
        if (report.HasDigit) parts.Add("digits");
        if (report.HasSymbol) parts.Add("symbols");
        return parts.Count == 0 ? "(empty)" : string.Join(", ", parts);
    }

    private static ConsoleColor ColorFor(int score) => score switch
    {
        <= 1 => ConsoleColor.Red,
        2 => ConsoleColor.Yellow,
        _ => ConsoleColor.Green,
    };

    private static int Usage(string usage)
    {
        ConsoleStyle.WriteLine($"usage: sentinel {usage}", ConsoleColor.Yellow);
        return 1;
    }

    private static int Unknown(string command)
    {
        ConsoleStyle.WriteLine($"unknown command: {command}", ConsoleColor.Red);
        Console.WriteLine();
        PrintUsage();
        return 1;
    }

    private static void PrintUsage()
    {
        ConsoleStyle.Header("Sentinel - command-line password security toolkit");
        Console.WriteLine("  sentinel analyze  <password>     score password strength and entropy");
        Console.WriteLine("  sentinel generate [length]       create a strong random password");
        Console.WriteLine("  sentinel hash     <text>         show SHA-256 and MD5 digests");
        Console.WriteLine("  sentinel crack    <sha256-hash>  run a dictionary attack");
        Console.WriteLine("  sentinel help                    show this message");
    }
}
