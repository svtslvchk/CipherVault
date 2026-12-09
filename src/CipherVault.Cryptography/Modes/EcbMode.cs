using CipherVault.Cryptography.Abstractions;

namespace CipherVault.Cryptography.Modes;

public sealed class EcbMode : IBlockCipherMode
{
    private readonly ISymmetricCipher _cipher;

    public EcbMode(ISymmetricCipher cipher)
    {
        BlockSizeInBytes = BlockModeBuffers.GetBlockSize(cipher);
        _cipher = cipher;
    }

    public int BlockSizeInBytes { get; }

    public void EncryptBlocks(ReadOnlySpan<byte> input, Span<byte> output)
    {
        BlockModeBuffers.Validate(input, output, BlockSizeInBytes);
        for (int offset = 0; offset < input.Length; offset += BlockSizeInBytes)
        {
            _cipher.EncryptBlock(input.Slice(offset, BlockSizeInBytes), output.Slice(offset, BlockSizeInBytes));
        }
    }

    public void DecryptBlocks(ReadOnlySpan<byte> input, Span<byte> output)
    {
        BlockModeBuffers.Validate(input, output, BlockSizeInBytes);
        for (int offset = 0; offset < input.Length; offset += BlockSizeInBytes)
        {
            _cipher.DecryptBlock(input.Slice(offset, BlockSizeInBytes), output.Slice(offset, BlockSizeInBytes));
        }
    }
}
