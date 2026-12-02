using CipherVault.Cryptography.Algorithms.Rc6;

namespace CipherVault.Tests.Algorithms.Rc6;

public sealed class Rc6PrimitivesTests
{
    [Fact]
    public void Parameters_MatchRc6With32BitWordsAnd20Rounds()
    {
        Assert.Equal(32, Rc6Parameters.WordSizeInBits);
        Assert.Equal(16, Rc6Parameters.BlockSizeInBytes);
        Assert.Equal(20, Rc6Parameters.RoundCount);
        Assert.Equal(44, Rc6Parameters.SubkeyCount);
        Assert.Equal(16, Rc6Parameters.KeySize128InBytes);
        Assert.Equal(24, Rc6Parameters.KeySize192InBytes);
        Assert.Equal(32, Rc6Parameters.KeySize256InBytes);
        Assert.Equal(5, Rc6Parameters.FixedRotationInBits);
        Assert.Equal(0xB7E15163u, Rc6Parameters.P32);
        Assert.Equal(0x9E3779B9u, Rc6Parameters.Q32);
    }

    [Theory]
    [InlineData(0x00000000u, 0x00000000u)]
    [InlineData(0x00000001u, 0x00000003u)]
    [InlineData(0x00010000u, 0x00010000u)]
    [InlineData(0x80000000u, 0x80000000u)]
    [InlineData(0xFFFFFFFFu, 0x00000001u)]
    public void Quadratic_ReturnsResultModuloTwoToThe32(uint value, uint expected)
    {
        Assert.Equal(expected, Rc6Primitives.Quadratic(value));
    }
}
