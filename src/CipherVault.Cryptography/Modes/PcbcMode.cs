using CipherVault.Cryptography.Abstractions;

namespace CipherVault.Cryptography.Modes;

public sealed class PcbcMode : IBlockCipherMode
{
    private readonly ISymmetricCipher _cipher;
    private readonly byte[] _iv;

    public PcbcMode(ISymmetricCipher cipher, ReadOnlySpan<byte> iv)
    {
        BlockSizeInBytes = BlockModeBuffers.GetBlockSize(cipher);
        _cipher = cipher;
        _iv = BlockModeBuffers.CopyIv(iv, BlockSizeInBytes);
    }

    public int BlockSizeInBytes { get; }

    public void EncryptBlocks(ReadOnlySpan<byte> input, Span<byte> output) => Transform(input, output, encrypt: true);

    public void DecryptBlocks(ReadOnlySpan<byte> input, Span<byte> output) => Transform(input, output, encrypt: false);

    private void Transform(ReadOnlySpan<byte> input, Span<byte> output, bool encrypt)
    {
        int blockSize = BlockSizeInBytes;
        BlockModeBuffers.Validate(input, output, blockSize);
        Span<byte> feedback = blockSize <= 256 ? stackalloc byte[blockSize] : new byte[blockSize];
        Span<byte> mixed = blockSize <= 256 ? stackalloc byte[blockSize] : new byte[blockSize];
        _iv.CopyTo(feedback);

        for (int offset = 0; offset < input.Length; offset += blockSize)
        {
            ReadOnlySpan<byte> source = input.Slice(offset, blockSize);
            Span<byte> destination = output.Slice(offset, blockSize);
            if (encrypt)
            {
                BlockModeBuffers.Xor(source, feedback, mixed);
                _cipher.EncryptBlock(mixed, destination);
            }
            else
            {
                _cipher.DecryptBlock(source, mixed);
                BlockModeBuffers.Xor(mixed, feedback, destination);
            }

            BlockModeBuffers.Xor(source, destination, feedback);
        }
    }
}
