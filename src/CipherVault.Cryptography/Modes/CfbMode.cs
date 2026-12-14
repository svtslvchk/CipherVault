using CipherVault.Cryptography.Abstractions;

namespace CipherVault.Cryptography.Modes;

public sealed class CfbMode : IBlockCipherMode
{
    private readonly ISymmetricCipher _cipher;
    private readonly byte[] _iv;

    public CfbMode(ISymmetricCipher cipher, ReadOnlySpan<byte> iv)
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
        Span<byte> gamma = blockSize <= 256 ? stackalloc byte[blockSize] : new byte[blockSize];
        ReadOnlySpan<byte> feedback = _iv;

        for (int offset = 0; offset < input.Length; offset += blockSize)
        {
            ReadOnlySpan<byte> source = input.Slice(offset, blockSize);
            Span<byte> destination = output.Slice(offset, blockSize);
            _cipher.EncryptBlock(feedback, gamma);
            BlockModeBuffers.Xor(source, gamma, destination);
            feedback = encrypt ? destination : source;
        }
    }
}
