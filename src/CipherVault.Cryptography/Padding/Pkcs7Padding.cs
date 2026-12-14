namespace CipherVault.Cryptography.Padding;

public static class Pkcs7Padding
{
    public static byte[] Pad(ReadOnlySpan<byte> data, int blockSize)
    {
        ValidateBlockSize(blockSize);

        int paddingLength = blockSize - data.Length % blockSize;
        byte[] padded = new byte[checked(data.Length + paddingLength)];
        data.CopyTo(padded);
        padded.AsSpan(data.Length).Fill((byte)paddingLength);

        return padded;
    }

    public static byte[] Unpad(ReadOnlySpan<byte> data, int blockSize)
    {
        ValidateBlockSize(blockSize);

        const string invalidPadding = "The data does not contain valid PKCS#7 padding.";
        if (data.IsEmpty || data.Length % blockSize != 0)
        {
            throw new ArgumentException(invalidPadding, nameof(data));
        }

        int paddingLength = data[^1];
        if (paddingLength == 0 || paddingLength > blockSize)
        {
            throw new ArgumentException(invalidPadding, nameof(data));
        }

        int dataLength = data.Length - paddingLength;
        int difference = 0;
        foreach (byte value in data[dataLength..])
        {
            difference |= value ^ paddingLength;
        }

        if (difference != 0)
        {
            throw new ArgumentException(invalidPadding, nameof(data));
        }

        return data[..dataLength].ToArray();
    }

    internal static void ValidateBlockSize(int blockSize)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(blockSize, 2);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(blockSize, (int)byte.MaxValue);
    }
}
