using System.Numerics;
using CipherVault.Cryptography.Algorithms.MacGuffin;

namespace CipherVault.Tests.Algorithms.MacGuffin;

public sealed class MacGuffinPermutationsTests
{
    [Fact]
    public void ExtractSBoxInput_MatchesTable1InLeastSignificantBitOrder()
    {
        (int A0, int A1, int B0, int B1, int C0, int C1)[] positions =
        [
            (2, 5, 6, 9, 11, 13),
            (1, 4, 7, 10, 8, 14),
            (3, 6, 8, 13, 0, 15),
            (12, 14, 1, 2, 4, 10),
            (0, 10, 3, 14, 6, 12),
            (7, 8, 12, 15, 1, 5),
            (9, 15, 5, 11, 2, 7),
            (11, 13, 0, 4, 3, 9)
        ];

        for (int boxIndex = 0; boxIndex < positions.Length; boxIndex++)
        {
            var (a0, a1, b0, b1, c0, c1) = positions[boxIndex];
            Assert.Equal((byte)0x01, MacGuffinPermutations.ExtractSBoxInput(boxIndex, (ushort)(1 << a0), 0, 0));
            Assert.Equal((byte)0x02, MacGuffinPermutations.ExtractSBoxInput(boxIndex, (ushort)(1 << a1), 0, 0));
            Assert.Equal((byte)0x04, MacGuffinPermutations.ExtractSBoxInput(boxIndex, 0, (ushort)(1 << b0), 0));
            Assert.Equal((byte)0x08, MacGuffinPermutations.ExtractSBoxInput(boxIndex, 0, (ushort)(1 << b1), 0));
            Assert.Equal((byte)0x10, MacGuffinPermutations.ExtractSBoxInput(boxIndex, 0, 0, (ushort)(1 << c0)));
            Assert.Equal((byte)0x20, MacGuffinPermutations.ExtractSBoxInput(boxIndex, 0, 0, (ushort)(1 << c1)));
            Assert.Equal(
                (byte)0x29,
                MacGuffinPermutations.ExtractSBoxInput(boxIndex, (ushort)(1 << a0), (ushort)(1 << b1), (ushort)(1 << c1)));
        }
    }

    [Fact]
    public void ExtractSBoxInput_UsesEachOfThe48ControlBitsExactlyOnce()
    {
        for (int bit = 0; bit < 16; bit++)
        {
            ushort oneBit = (ushort)(1 << bit);
            Assert.Equal(1, CountSBoxInputBits(oneBit, 0, 0));
            Assert.Equal(1, CountSBoxInputBits(0, oneBit, 0));
            Assert.Equal(1, CountSBoxInputBits(0, 0, oneBit));
        }
    }

    [Theory]
    [InlineData((byte)0, 0x0000)]
    [InlineData((byte)1, 0x0001)]
    [InlineData((byte)2, 0x0002)]
    public void PlaceSBoxOutput_MapsEachBitToItsPositionInTable2(byte value, int firstBoxOutput)
    {
        int expected = firstBoxOutput;
        for (int boxIndex = 0; boxIndex < 8; boxIndex++)
        {
            Assert.Equal((ushort)expected, MacGuffinPermutations.PlaceSBoxOutput(boxIndex, value));
            expected *= 4;
        }
    }

    [Fact]
    public void PlaceSBoxOutput_CoversAll16PositionsWithoutOverlap()
    {
        ushort occupied = 0;
        for (int boxIndex = 0; boxIndex < 8; boxIndex++)
        {
            ushort output = MacGuffinPermutations.PlaceSBoxOutput(boxIndex, 3);

            Assert.Equal(2, BitOperations.PopCount(output));
            Assert.Equal(0, occupied & output);
            occupied |= output;
        }

        Assert.Equal(ushort.MaxValue, occupied);
    }

    [Fact]
    public void Permutations_RejectValuesOutsideTheirDomains()
    {
        Assert.Throws<ArgumentOutOfRangeException>("boxIndex", () => MacGuffinPermutations.ExtractSBoxInput(-1, 0, 0, 0));
        Assert.Throws<ArgumentOutOfRangeException>("boxIndex", () => MacGuffinPermutations.ExtractSBoxInput(8, 0, 0, 0));
        Assert.Throws<ArgumentOutOfRangeException>("boxIndex", () => MacGuffinPermutations.PlaceSBoxOutput(-1, 0));
        Assert.Throws<ArgumentOutOfRangeException>("boxIndex", () => MacGuffinPermutations.PlaceSBoxOutput(8, 0));
        Assert.Throws<ArgumentOutOfRangeException>("value", () => MacGuffinPermutations.PlaceSBoxOutput(0, 4));
    }

    private static int CountSBoxInputBits(ushort a, ushort b, ushort c)
    {
        int count = 0;
        for (int boxIndex = 0; boxIndex < 8; boxIndex++)
        {
            count += BitOperations.PopCount(MacGuffinPermutations.ExtractSBoxInput(boxIndex, a, b, c));
        }

        return count;
    }
}
