namespace CipherVault.Cryptography.Primitives;

public static class WordRotations
{
    public static uint RotateLeft(uint value, int count)
    {
        int shift = count & 31;
        if (shift == 0)
        {
            return value;
        }

        return (value << shift) | (value >> (32 - shift));
    }

    public static uint RotateRight(uint value, int count)
    {
        int shift = count & 31;
        if (shift == 0)
        {
            return value;
        }

        return (value >> shift) | (value << (32 - shift));
    }
}
