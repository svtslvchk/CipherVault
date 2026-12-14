using System.Security.Cryptography;

namespace CipherVault.Cryptography.Padding;

public static class BlockPadding
{
    public static byte[] Pad(ReadOnlySpan<byte> data, int blockSize, PaddingMode mode)
    {
        ValidateMode(mode);
        if (mode == PaddingMode.PKCS7)
        {
            return Pkcs7Padding.Pad(data, blockSize);
        }

        Pkcs7Padding.ValidateBlockSize(blockSize);
        int remainder = data.Length % blockSize;
        if (mode == PaddingMode.Zeros && remainder == 0)
        {
            return data.ToArray();
        }

        int paddingLength = blockSize - remainder;
        byte[] padded = new byte[checked(data.Length + paddingLength)];
        data.CopyTo(padded);
        if (mode == PaddingMode.ISO10126)
        {
            RandomNumberGenerator.Fill(padded.AsSpan(data.Length, paddingLength - 1));
        }

        if (mode != PaddingMode.Zeros)
        {
            padded[^1] = (byte)paddingLength;
        }

        return padded;
    }

    public static byte[] Unpad(ReadOnlySpan<byte> data, int blockSize, PaddingMode mode, int? originalLength = null)
    {
        ValidateMode(mode);
        if (mode == PaddingMode.PKCS7)
        {
            byte[] plaintext = Pkcs7Padding.Unpad(data, blockSize);
            ValidateOriginalLength(originalLength, plaintext.Length);
            return plaintext;
        }

        Pkcs7Padding.ValidateBlockSize(blockSize);
        const string invalidPadding = "The data does not contain valid padding.";
        if (data.Length % blockSize != 0)
        {
            throw new ArgumentException(invalidPadding, nameof(data));
        }

        if (mode == PaddingMode.Zeros)
        {
            int length = originalLength
                ?? throw new ArgumentNullException(nameof(originalLength), "Zero padding requires the original data length.");
            if (length < 0 || length > data.Length || data.Length - length >= blockSize)
            {
                throw new ArgumentOutOfRangeException(nameof(originalLength));
            }

            if (data[length..].ContainsAnyExcept((byte)0))
            {
                throw new ArgumentException(invalidPadding, nameof(data));
            }

            return data[..length].ToArray();
        }

        if (data.IsEmpty || data[^1] == 0 || data[^1] > blockSize)
        {
            throw new ArgumentException(invalidPadding, nameof(data));
        }

        int unpaddedLength = data.Length - data[^1];
        if (mode == PaddingMode.ANSIX923 && data[unpaddedLength..^1].ContainsAnyExcept((byte)0))
        {
            throw new ArgumentException(invalidPadding, nameof(data));
        }

        ValidateOriginalLength(originalLength, unpaddedLength);
        return data[..unpaddedLength].ToArray();
    }

    internal static void ValidateMode(PaddingMode mode)
    {
        if (mode is not (PaddingMode.PKCS7 or PaddingMode.Zeros or PaddingMode.ANSIX923 or PaddingMode.ISO10126))
        {
            throw new ArgumentOutOfRangeException(nameof(mode));
        }
    }

    private static void ValidateOriginalLength(int? originalLength, int actualLength)
    {
        if (originalLength.HasValue && originalLength.Value != actualLength)
        {
            throw new ArgumentException("The unpadded data does not match the original length.", nameof(originalLength));
        }
    }
}
