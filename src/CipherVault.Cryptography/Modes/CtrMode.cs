using CipherVault.Cryptography.Abstractions;

namespace CipherVault.Cryptography.Modes;

public sealed class CtrMode : IBlockCipherMode
{
    private readonly ISymmetricCipher _cipher;
    private readonly byte[] _initialCounter;

    public CtrMode(ISymmetricCipher cipher, ReadOnlySpan<byte> iv)
    {
        BlockSizeInBytes = BlockModeBuffers.GetBlockSize(cipher);
        _cipher = cipher;
        _initialCounter = BlockModeBuffers.CopyIv(iv, BlockSizeInBytes);
    }

    public int BlockSizeInBytes { get; }

    public void EncryptBlocks(ReadOnlySpan<byte> input, Span<byte> output)
    {
        int blockSize = BlockSizeInBytes;
        BlockModeBuffers.Validate(input, output, blockSize);
        BigEndianCounter.ValidateBlockCount(input, blockSize, 1);

        Span<byte> counter = blockSize <= 256 ? stackalloc byte[blockSize] : new byte[blockSize];
        Span<byte> gamma = blockSize <= 256 ? stackalloc byte[blockSize] : new byte[blockSize];
        _initialCounter.CopyTo(counter);

        for (int offset = 0; offset < input.Length; offset += blockSize)
        {
            _cipher.EncryptBlock(counter, gamma);
            BlockModeBuffers.Xor(input.Slice(offset, blockSize), gamma, output.Slice(offset, blockSize));
            BigEndianCounter.Advance(counter, 1);
        }
    }

    public void DecryptBlocks(ReadOnlySpan<byte> input, Span<byte> output) => EncryptBlocks(input, output);
}
