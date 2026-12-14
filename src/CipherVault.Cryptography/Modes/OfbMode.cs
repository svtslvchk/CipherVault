using CipherVault.Cryptography.Abstractions;

namespace CipherVault.Cryptography.Modes;

public sealed class OfbMode : IBlockCipherMode
{
    private readonly ISymmetricCipher _cipher;
    private readonly byte[] _iv;

    public OfbMode(ISymmetricCipher cipher, ReadOnlySpan<byte> iv)
    {
        BlockSizeInBytes = BlockModeBuffers.GetBlockSize(cipher);
        _cipher = cipher;
        _iv = BlockModeBuffers.CopyIv(iv, BlockSizeInBytes);
    }

    public int BlockSizeInBytes { get; }

    public void EncryptBlocks(ReadOnlySpan<byte> input, Span<byte> output)
    {
        int blockSize = BlockSizeInBytes;
        BlockModeBuffers.Validate(input, output, blockSize);
        Span<byte> feedback = blockSize <= 256 ? stackalloc byte[blockSize] : new byte[blockSize];
        Span<byte> gamma = blockSize <= 256 ? stackalloc byte[blockSize] : new byte[blockSize];
        _iv.CopyTo(feedback);

        for (int offset = 0; offset < input.Length; offset += blockSize)
        {
            _cipher.EncryptBlock(feedback, gamma);
            BlockModeBuffers.Xor(input.Slice(offset, blockSize), gamma, output.Slice(offset, blockSize));
            Span<byte> previous = feedback;
            feedback = gamma;
            gamma = previous;
        }
    }

    public void DecryptBlocks(ReadOnlySpan<byte> input, Span<byte> output) => EncryptBlocks(input, output);
}
