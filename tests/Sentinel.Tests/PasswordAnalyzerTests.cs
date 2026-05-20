using Sentinel.Security;
using Xunit;

namespace Sentinel.Tests;

public class PasswordAnalyzerTests
{
    [Fact]
    public void CommonPassword_IsRatedCritical()
    {
        PasswordReport report = PasswordAnalyzer.Analyze("password");
        Assert.True(report.IsCommon);
        Assert.Equal(Strength.Critical, report.Strength);
        Assert.Equal(0, report.Score);
    }

    [Fact]
    public void EmptyPassword_ScoresZero()
    {
        Assert.Equal(0, PasswordAnalyzer.Analyze("").Score);
    }

    [Fact]
    public void LongVariedPassword_IsRatedHighly()
    {
        PasswordReport report = PasswordAnalyzer.Analyze("Tr0ub4dor&3xtraLong!");
        Assert.True(report.Score >= 3);
        Assert.True(report.HasLower && report.HasUpper && report.HasDigit && report.HasSymbol);
        Assert.False(report.IsCommon);
    }

    [Fact]
    public void Entropy_GrowsWithLength()
    {
        double shorter = PasswordAnalyzer.Analyze("aB3$x").EntropyBits;
        double longer = PasswordAnalyzer.Analyze("aB3$xaB3$xaB3$x").EntropyBits;
        Assert.True(longer > shorter);
    }

    [Fact]
    public void PoolSize_ReflectsTheCharacterClassesUsed()
    {
        Assert.Equal(26, PasswordAnalyzer.Analyze("abcdef").PoolSize);
        Assert.Equal(94, PasswordAnalyzer.Analyze("aB3$").PoolSize);
    }
}
