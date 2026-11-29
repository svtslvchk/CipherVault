namespace CipherVault.Cryptography.Primitives;

public static class BitPrimitives
{
    private const int WordSizeInBits = 32;

    public static uint CreateMask(int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, WordSizeInBits);

        return count == WordSizeInBits ? uint.MaxValue : (1u << count) - 1u;
    }

    public static uint GetBit(uint value, int index)
    {
        ValidateBitIndex(index);

        return (value >> index) & 1u;
    }

    public static uint ExtractBits(uint value, int offset, int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(offset, WordSizeInBits);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, WordSizeInBits - offset);

        return count == 0 ? 0u : (value >> offset) & CreateMask(count);
    }

    public static uint SetBit(uint value, int index)
    {
        ValidateBitIndex(index);

        return value | (1u << index);
    }

    public static uint ClearBit(uint value, int index)
    {
        ValidateBitIndex(index);

        return value & ~(1u << index);
    }

    private static void ValidateBitIndex(int index)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(index);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index, WordSizeInBits);
    }
}
