using System.Numerics;
using CipherVault.Cryptography.Primitives;

namespace CipherVault.Tests.Primitives;

public sealed class WordRotationsTests
{
    public static TheoryData<int, int> RotationCounts => new()
    {
        { 0, 0 },
        { 1, 1 },
        { 31, 31 },
        { 32, 0 },
        { 33, 1 },
        { 64, 0 },
        { -1, 31 },
        { -32, 0 },
        { int.MinValue, 0 },
        { int.MaxValue, 31 }
    };

    [Theory]
    [InlineData(0x00000001u, 1, 0x00000002u)]
    [InlineData(0x80000000u, 1, 0x00000001u)]
    [InlineData(0x12345678u, 8, 0x34567812u)]
    [InlineData(0x12345678u, 16, 0x56781234u)]
    public void RotateLeft_MatchesKnownResult(uint value, int count, uint expected)
    {
        Assert.Equal(expected, WordRotations.RotateLeft(value, count));
    }

    [Theory]
    [InlineData(0x00000001u, 1, 0x80000000u)]
    [InlineData(0x80000000u, 1, 0x40000000u)]
    [InlineData(0x12345678u, 8, 0x78123456u)]
    public void RotateRight_MatchesKnownResult(uint value, int count, uint expected)
    {
        Assert.Equal(expected, WordRotations.RotateRight(value, count));
    }

    [Theory]
    [MemberData(nameof(RotationCounts))]
    public void Rotations_MatchReferenceAtNormalizedCount(int count, int normalizedCount)
    {
        const uint value = 0x12345678u;

        Assert.Equal(BitOperations.RotateLeft(value, normalizedCount), WordRotations.RotateLeft(value, count));
        Assert.Equal(BitOperations.RotateRight(value, normalizedCount), WordRotations.RotateRight(value, count));
    }

    [Theory]
    [InlineData(0x00000000u, 8)]
    [InlineData(0xFFFFFFFFu, -1)]
    [InlineData(0x80000001u, 31)]
    [InlineData(0x12345678u, -7)]
    [InlineData(0xDEADBEEFu, 33)]
    [InlineData(0xDEADBEEFu, int.MinValue)]
    [InlineData(0xDEADBEEFu, int.MaxValue)]
    public void Rotations_InOppositeDirections_RestoreWord(uint value, int count)
    {
        uint left = WordRotations.RotateLeft(value, count);
        uint right = WordRotations.RotateRight(value, count);

        Assert.Equal(value, WordRotations.RotateRight(left, count));
        Assert.Equal(value, WordRotations.RotateLeft(right, count));
    }

    [Theory]
    [InlineData(0x12345678u, 8, 16)]
    [InlineData(0x80000001u, 31, 1)]
    [InlineData(0xDEADBEEFu, -7, 3)]
    [InlineData(0xDEADBEEFu, int.MaxValue, int.MaxValue)]
    [InlineData(0xDEADBEEFu, int.MinValue, -1)]
    public void Rotations_InSameDirection_ComposeModulo32(uint value, int firstCount, int secondCount)
    {
        int combinedCount = (int)(((long)firstCount + secondCount) & 31);
        uint left = WordRotations.RotateLeft(value, firstCount);
        uint right = WordRotations.RotateRight(value, firstCount);

        Assert.Equal(WordRotations.RotateLeft(value, combinedCount), WordRotations.RotateLeft(left, secondCount));
        Assert.Equal(WordRotations.RotateRight(value, combinedCount), WordRotations.RotateRight(right, secondCount));
    }

    [Theory]
    [InlineData(0x00000000u, 0xFFFFFFFFu)]
    [InlineData(0x80000001u, 0x55555555u)]
    [InlineData(0x12345678u, 0xDEADBEEFu)]
    public void Rotations_SatisfyPropertiesAcrossAllShiftCounts(uint a, uint b)
    {
        int setBits = BitOperations.PopCount(a);
        for (int count = 0; count < 32; count++)
        {
            uint left = WordRotations.RotateLeft(a, count);
            uint right = WordRotations.RotateRight(a, count);

            Assert.Equal(BitOperations.RotateLeft(a, count), left);
            Assert.Equal(BitOperations.RotateRight(a, count), right);
            Assert.Equal(a, WordRotations.RotateRight(left, count));
            Assert.Equal(a, WordRotations.RotateLeft(right, count));
            Assert.Equal(left, WordRotations.RotateLeft(a, count + 32));
            Assert.Equal(right, WordRotations.RotateRight(a, count + 32));
            Assert.Equal(setBits, BitOperations.PopCount(left));
            Assert.Equal(setBits, BitOperations.PopCount(right));
            Assert.Equal(left ^ WordRotations.RotateLeft(b, count), WordRotations.RotateLeft(a ^ b, count));
            Assert.Equal(right ^ WordRotations.RotateRight(b, count), WordRotations.RotateRight(a ^ b, count));

            for (int next = 0; next < 32; next++)
            {
                int combined = (count + next) % 32;
                Assert.Equal(BitOperations.RotateLeft(a, combined), WordRotations.RotateLeft(left, next));
                Assert.Equal(BitOperations.RotateRight(a, combined), WordRotations.RotateRight(right, next));
            }
        }
    }
}
