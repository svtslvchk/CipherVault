using CipherVault.Cryptography.Algorithms.MacGuffin;

namespace CipherVault.Tests.Algorithms.MacGuffin;

public sealed class MacGuffinSBoxesTests
{
    [Fact]
    public void Substitute_AcceptsAll64InputsForEachOfTheEightBoxes()
    {
        for (int boxIndex = 0; boxIndex < 8; boxIndex++)
        {
            for (byte input = 0; input < 64; input++)
            {
                Assert.InRange(MacGuffinSBoxes.Substitute(boxIndex, input), (byte)0, (byte)3);
            }
        }
    }

    [Fact]
    public void Substitute_MatchesTable3AtSelectedIndicesInEveryBox()
    {
        AssertColumn(0, [2, 3, 2, 1, 0, 2, 0, 3]);
        AssertColumn(14, [2, 0, 1, 2, 0, 2, 3, 1]);
        AssertColumn(31, [2, 1, 1, 3, 0, 2, 0, 0]);
        AssertColumn(32, [0, 0, 3, 2, 0, 3, 1, 1]);
        AssertColumn(63, [3, 3, 2, 2, 1, 3, 2, 3]);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(8)]
    public void Substitute_RejectsAnInvalidBoxIndex(int boxIndex)
    {
        Assert.Throws<ArgumentOutOfRangeException>("boxIndex", () => MacGuffinSBoxes.Substitute(boxIndex, 0));
    }

    [Theory]
    [InlineData((byte)64)]
    [InlineData(byte.MaxValue)]
    public void Substitute_RejectsAnInputOutsideSixBits(byte input)
    {
        for (int boxIndex = 0; boxIndex < 8; boxIndex++)
        {
            Assert.Throws<ArgumentOutOfRangeException>("input", () => MacGuffinSBoxes.Substitute(boxIndex, input));
        }
    }

    private static void AssertColumn(byte input, ReadOnlySpan<byte> expected)
    {
        for (int boxIndex = 0; boxIndex < expected.Length; boxIndex++)
        {
            Assert.Equal(expected[boxIndex], MacGuffinSBoxes.Substitute(boxIndex, input));
        }
    }
}
