using CipherVault.Cryptography.Algorithms.MacGuffin;

namespace CipherVault.Tests.Algorithms.MacGuffin;

public sealed class MacGuffinSBoxesTests
{
    [Theory]
    [InlineData(0, "2003311002303321122002231331011203122220300301313123311212201003")]
    [InlineData(1, "3113202103301202321001322003132103221231210330101320210230110233")]
    [InlineData(2, "2301302301103012103221123203032131020330203312013013022113212012")]
    [InlineData(3, "1332231100033021100120123122023321033000223113323310112312012002")]
    [InlineData(4, "0223001210213301211013323103223003021231213210233033201302100121")]
    [InlineData(5, "2213203031020321003113022013113230213012032123121302012110303203")]
    [InlineData(6, "0330032130032132122131121023021010033332211012212331002302103102")]
    [InlineData(7, "3103230202313110223110231002231010310211302222030302233031111023")]
    public void Substitute_MatchesAll64EntriesInTable3(int boxIndex, string expected)
    {
        for (byte input = 0; input < 64; input++)
        {
            Assert.Equal((byte)(expected[input] - '0'), MacGuffinSBoxes.Substitute(boxIndex, input));
        }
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
