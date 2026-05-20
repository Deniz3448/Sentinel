using Sentinel.Security;
using Xunit;

namespace Sentinel.Tests;

public class PasswordGeneratorTests
{
    [Theory]
    [InlineData(8)]
    [InlineData(16)]
    [InlineData(64)]
    public void Generate_ProducesTheRequestedLength(int length)
    {
        Assert.Equal(length, PasswordGenerator.Generate(length).Length);
    }

    [Fact]
    public void Generate_IncludesEveryCharacterClass()
    {
        string password = PasswordGenerator.Generate(12);
        Assert.Contains(password, (char c) => char.IsLower(c));
        Assert.Contains(password, (char c) => char.IsUpper(c));
        Assert.Contains(password, (char c) => char.IsDigit(c));
        Assert.Contains(password, (char c) => !char.IsLetterOrDigit(c));
    }

    [Fact]
    public void Generate_ProducesDifferentPasswordsEachCall()
    {
        Assert.NotEqual(PasswordGenerator.Generate(20), PasswordGenerator.Generate(20));
    }

    [Theory]
    [InlineData(4)]
    [InlineData(500)]
    public void Generate_RejectsLengthsOutsideTheSupportedRange(int length)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => PasswordGenerator.Generate(length));
    }

    [Fact]
    public void Generate_OutputIsRatedStronglyByTheAnalyzer()
    {
        PasswordReport report = PasswordAnalyzer.Analyze(PasswordGenerator.Generate(16));
        Assert.True(report.Score >= 3);
    }
}
