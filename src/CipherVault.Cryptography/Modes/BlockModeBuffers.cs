using CipherVault.Cryptography.Abstractions;

namespace CipherVault.Cryptography.Modes;

internal static class BlockModeBuffers
{
    internal static int GetBlockSize(ISymmetricCipher cipher)
    {
        ArgumentNullException.ThrowIfNull(cipher);
        int blockSize = cipher.BlockSizeInBytes;
        if (blockSize <= 0)
        {
            throw new ArgumentException("The cipher must report a positive block size.", nameof(cipher));
        }

        return blockSize;
    }

    internal static void Validate(ReadOnlySpan<byte> input, Span<byte> output, int blockSize)
    {
        if (input.Length % blockSize != 0)
        {
            throw new ArgumentException("The input length must be a multiple of the block size.", nameof(input));
        }

        if (output.Length != input.Length)
        {
            throw new ArgumentException("The output must have the same length as the input.", nameof(output));
        }

        if (input.Overlaps(output))
        {
            throw new ArgumentException("The input and output buffers must be disjoint.", nameof(output));
        }
    }

    internal static byte[] CopyIv(ReadOnlySpan<byte> iv, int blockSize)
    {
        if (iv.Length != blockSize)
        {
            throw new ArgumentException("The IV must have the same length as a cipher block.", nameof(iv));
        }

        return iv.ToArray();
    }

    internal static void Xor(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right, Span<byte> output)
    {
        for (int index = 0; index < output.Length; index++)
        {
            output[index] = (byte)(left[index] ^ right[index]);
        }
    }
}
