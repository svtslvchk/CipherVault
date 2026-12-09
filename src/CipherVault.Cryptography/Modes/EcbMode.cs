using CipherVault.Cryptography.Abstractions;

namespace CipherVault.Cryptography.Modes;

public sealed class EcbMode : IBlockCipherMode
{
    private readonly ISymmetricCipher _cipher;

    public EcbMode(ISymmetricCipher cipher)
    {
        ArgumentNullException.ThrowIfNull(cipher);
        int blockSize = cipher.BlockSizeInBytes;
        if (blockSize <= 0)
        {
            throw new ArgumentException("The cipher must report a positive block size.", nameof(cipher));
        }

        _cipher = cipher;
        BlockSizeInBytes = blockSize;
    }

    public int BlockSizeInBytes { get; }

    public void EncryptBlocks(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBuffers(input, output);
        for (int offset = 0; offset < input.Length; offset += BlockSizeInBytes)
        {
            _cipher.EncryptBlock(input.Slice(offset, BlockSizeInBytes), output.Slice(offset, BlockSizeInBytes));
        }
    }

    public void DecryptBlocks(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBuffers(input, output);
        for (int offset = 0; offset < input.Length; offset += BlockSizeInBytes)
        {
            _cipher.DecryptBlock(input.Slice(offset, BlockSizeInBytes), output.Slice(offset, BlockSizeInBytes));
        }
    }

    private void ValidateBuffers(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.Length % BlockSizeInBytes != 0)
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
}
