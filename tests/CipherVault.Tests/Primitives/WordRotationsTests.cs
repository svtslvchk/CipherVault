using System.Numerics;
using CipherVault.Cryptography.Primitives;

namespace CipherVault.Tests.Primitives;

public sealed class WordRotationsTests
{
    [Theory]
    [InlineData(32, 0)]
    [InlineData(33, 1)]
    [InlineData(-1, 31)]
    [InlineData(int.MinValue, 0)]
    [InlineData(int.MaxValue, 31)]
    public void Rotations_NormalizeSignedCountsAndRestoreTheWord(int count, int normalized)
    {
        const uint value = 0x80000001u;
        uint left = WordRotations.RotateLeft(value, count);
        uint right = WordRotations.RotateRight(value, count);

        Assert.Equal(BitOperations.RotateLeft(value, normalized), left);
        Assert.Equal(BitOperations.RotateRight(value, normalized), right);
        Assert.Equal(value, WordRotations.RotateRight(left, count));
        Assert.Equal(value, WordRotations.RotateLeft(right, count));
    }

    [Fact]
    public void Rotations_ComposeModulo32AndPreserveBitProperties()
    {
        const uint a = 0x92345678u;
        const uint b = 0xAAAAAAAAu;
        const int first = 27;
        const int second = 13;
        const int combined = 8;
        uint left = WordRotations.RotateLeft(a, first);
        uint right = WordRotations.RotateRight(a, first);

        Assert.Equal(BitOperations.RotateLeft(a, combined), WordRotations.RotateLeft(left, second));
        Assert.Equal(BitOperations.RotateRight(a, combined), WordRotations.RotateRight(right, second));
        Assert.Equal(left, WordRotations.RotateLeft(a, first + 32));
        Assert.Equal(right, WordRotations.RotateRight(a, first + 32));
        Assert.Equal(BitOperations.PopCount(a), BitOperations.PopCount(left));
        Assert.Equal(BitOperations.PopCount(a), BitOperations.PopCount(right));
        Assert.Equal(left ^ WordRotations.RotateLeft(b, first), WordRotations.RotateLeft(a ^ b, first));
        Assert.Equal(right ^ WordRotations.RotateRight(b, first), WordRotations.RotateRight(a ^ b, first));
    }
}
