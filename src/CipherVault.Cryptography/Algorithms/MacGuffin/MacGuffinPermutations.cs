using CipherVault.Cryptography.Primitives;

namespace CipherVault.Cryptography.Algorithms.MacGuffin;

internal static class MacGuffinPermutations
{
    private const int BoxCount = 8;
    private const int InputBitsPerBox = 6;
    private const int OutputBitsPerBox = 2;

    private static ReadOnlySpan<byte> InputBitPositions =>
    [
         2,  5,   6,  9,  11, 13,
         1,  4,   7, 10,   8, 14,
         3,  6,   8, 13,   0, 15,
        12, 14,   1,  2,   4, 10,
         0, 10,   3, 14,   6, 12,
         7,  8,  12, 15,   1,  5,
         9, 15,   5, 11,   2,  7,
        11, 13,   0,  4,   3,  9
    ];

    internal static byte ExtractSBoxInput(int boxIndex, ushort a, ushort b, ushort c)
    {
        ValidateBoxIndex(boxIndex);
        ReadOnlySpan<byte> positions = InputBitPositions.Slice(boxIndex * InputBitsPerBox, InputBitsPerBox);

        uint input = BitPrimitives.GetBit(a, positions[0])
            | (BitPrimitives.GetBit(a, positions[1]) << 1)
            | (BitPrimitives.GetBit(b, positions[2]) << 2)
            | (BitPrimitives.GetBit(b, positions[3]) << 3)
            | (BitPrimitives.GetBit(c, positions[4]) << 4)
            | (BitPrimitives.GetBit(c, positions[5]) << 5);

        return (byte)input;
    }

    internal static ushort PlaceSBoxOutput(int boxIndex, byte value)
    {
        ValidateBoxIndex(boxIndex);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(value, (byte)3);

        return (ushort)(value << (OutputBitsPerBox * boxIndex));
    }

    private static void ValidateBoxIndex(int boxIndex)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(boxIndex);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(boxIndex, BoxCount);
    }
}
