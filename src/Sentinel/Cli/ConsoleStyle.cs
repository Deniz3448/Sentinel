namespace Sentinel.Cli;

/// <summary>Small helpers for consistent, colourful console output.</summary>
public static class ConsoleStyle
{
    /// <summary>Writes <paramref name="text"/> in <paramref name="color"/>, then restores the colour.</summary>
    public static void Write(string text, ConsoleColor color)
    {
        ConsoleColor previous = Console.ForegroundColor;
        Console.ForegroundColor = color;
        Console.Write(text);
        Console.ForegroundColor = previous;
    }

    /// <summary>Writes a coloured line of text.</summary>
    public static void WriteLine(string text, ConsoleColor color) =>
        Write(text + Environment.NewLine, color);

    /// <summary>Writes a cyan section header underlined with dashes.</summary>
    public static void Header(string text)
    {
        WriteLine(text, ConsoleColor.Cyan);
        WriteLine(new string('-', text.Length), ConsoleColor.DarkGray);
    }
}
