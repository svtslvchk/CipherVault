using System.Numerics;

namespace CipherVault.Cryptography.Modes;

internal static class BigEndianCounter
{
    internal static void ValidateBlockCount(ReadOnlySpan<byte> input, int blockSize, ulong step)
    {
        long periodBits = 8L * blockSize - BitOperations.TrailingZeroCount(step);
        if (periodBits < 31 && input.Length / blockSize > (1 << (int)periodBits))
        {
            throw new ArgumentException("The message would repeat a counter value.", nameof(input));
        }
    }

    internal static void Advance(Span<byte> counter, ulong step)
    {
        for (int index = counter.Length - 1; index >= 0 && step != 0; index--)
        {
            ulong sum = counter[index] + (step & byte.MaxValue);
            counter[index] = (byte)(sum & byte.MaxValue);
            step = (step >> 8) + (sum >> 8);
        }
    }
}
