using Sentinel.Security;
using Xunit;

namespace Sentinel.Tests;

public class HashServiceTests
{
    [Fact]
    public void Sha256_MatchesAKnownVector()
    {
        Assert.Equal(
            "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
            HashService.Sha256Hex("foo"));
    }

    [Fact]
    public void Md5_MatchesAKnownVector()
    {
        Assert.Equal("acbd18db4cc2f85cedef654fccc4a4d8", HashService.Md5Hex("foo"));
    }

    [Fact]
    public void Sha256_IsDeterministic()
    {
        Assert.Equal(HashService.Sha256Hex("repeat-me"), HashService.Sha256Hex("repeat-me"));
    }

    [Fact]
    public void Sha256_IsCaseSensitive()
    {
        Assert.NotEqual(HashService.Sha256Hex("abc"), HashService.Sha256Hex("ABC"));
    }
}
