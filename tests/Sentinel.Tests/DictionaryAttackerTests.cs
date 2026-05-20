using Sentinel.Security;
using Xunit;

namespace Sentinel.Tests;

public class DictionaryAttackerTests
{
    [Fact]
    public void Crack_RecoversACommonPassword()
    {
        string hash = HashService.Sha256Hex("qwerty");
        CrackResult result = DictionaryAttacker.Crack(hash);
        Assert.True(result.Cracked);
        Assert.Equal("qwerty", result.Password);
    }

    [Fact]
    public void Crack_FailsForAStrongPassword()
    {
        string hash = HashService.Sha256Hex("9x!Qz_VeryUnlikely-2026");
        CrackResult result = DictionaryAttacker.Crack(hash);
        Assert.False(result.Cracked);
        Assert.Null(result.Password);
    }

    [Fact]
    public void Crack_IgnoresCaseAndWhitespaceInTheHash()
    {
        string hash = $"  {HashService.Sha256Hex("admin").ToUpperInvariant()}  ";
        Assert.True(DictionaryAttacker.Crack(hash).Cracked);
    }

    [Fact]
    public void Crack_CountsTheNumberOfAttempts()
    {
        // "123456" is the first entry in the wordlist, so it is found immediately.
        CrackResult result = DictionaryAttacker.Crack(HashService.Sha256Hex("123456"));
        Assert.Equal(1, result.Attempts);
    }
}
