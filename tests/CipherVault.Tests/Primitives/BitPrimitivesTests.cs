using CipherVault.Cryptography.Primitives;

namespace CipherVault.Tests.Primitives;

public sealed class BitPrimitivesTests
{
    [Theory]
    [InlineData(0, 0x00000000u)]
    [InlineData(17, 0x0001FFFFu)]
    [InlineData(32, 0xFFFFFFFFu)]
    public void CreateMask_SetsOnlyRequestedLowBits(int count, uint expected)
    {
        Assert.Equal(expected, BitPrimitives.CreateMask(count));
    }

    [Theory]
    [InlineData(0, 0u, 0x80000001u, 0x80000000u)]
    [InlineData(31, 1u, 0x80000000u, 0x00000000u)]
    public void SingleBitOperations_AffectOnlyTheSelectedBit(int index, uint bit, uint expectedSet, uint expectedClear)
    {
        const uint value = 0x80000000u;
        uint set = BitPrimitives.SetBit(value, index);
        uint cleared = BitPrimitives.ClearBit(value, index);

        Assert.Equal(bit, BitPrimitives.GetBit(value, index));
        Assert.Equal(expectedSet, set);
        Assert.Equal(expectedClear, cleared);
        Assert.Equal(set, BitPrimitives.SetBit(set, index));
        Assert.Equal(cleared, BitPrimitives.ClearBit(cleared, index));
    }

    [Theory]
    [InlineData(0, 32, 0xDEADBEEFu)]
    [InlineData(32, 0, 0x0u)]
    [InlineData(7, 9, 0x17Du)]
    public void ExtractBits_HandlesFullEmptyAndUnalignedRanges(int offset, int count, uint expected)
    {
        Assert.Equal(expected, BitPrimitives.ExtractBits(0xDEADBEEFu, offset, count));
    }

    [Fact]
    public void CreateMask_RejectsCountsOutsideTheWord()
    {
        Assert.Throws<ArgumentOutOfRangeException>("count", () => BitPrimitives.CreateMask(-1));
        Assert.Throws<ArgumentOutOfRangeException>("count", () => BitPrimitives.CreateMask(33));
    }

    [Fact]
    public void SingleBitOperations_RejectIndicesOutsideTheWord()
    {
        Assert.Throws<ArgumentOutOfRangeException>("index", () => BitPrimitives.GetBit(0u, -1));
        Assert.Throws<ArgumentOutOfRangeException>("index", () => BitPrimitives.GetBit(0u, 32));
        Assert.Throws<ArgumentOutOfRangeException>("index", () => BitPrimitives.SetBit(0u, -1));
        Assert.Throws<ArgumentOutOfRangeException>("index", () => BitPrimitives.SetBit(0u, 32));
        Assert.Throws<ArgumentOutOfRangeException>("index", () => BitPrimitives.ClearBit(0u, -1));
        Assert.Throws<ArgumentOutOfRangeException>("index", () => BitPrimitives.ClearBit(0u, 32));
    }

    [Fact]
    public void ExtractBits_RejectsInvalidOffsetsAndCountsWithoutOverflow()
    {
        Assert.Throws<ArgumentOutOfRangeException>("offset", () => BitPrimitives.ExtractBits(0u, -1, 0));
        Assert.Throws<ArgumentOutOfRangeException>("offset", () => BitPrimitives.ExtractBits(0u, 33, 0));
        Assert.Throws<ArgumentOutOfRangeException>("offset", () => BitPrimitives.ExtractBits(0u, int.MinValue, 0));
        Assert.Throws<ArgumentOutOfRangeException>("count", () => BitPrimitives.ExtractBits(0u, 0, -1));
        Assert.Throws<ArgumentOutOfRangeException>("count", () => BitPrimitives.ExtractBits(0u, 32, 1));
        Assert.Throws<ArgumentOutOfRangeException>("count", () => BitPrimitives.ExtractBits(0u, 31, int.MaxValue));
    }
}
