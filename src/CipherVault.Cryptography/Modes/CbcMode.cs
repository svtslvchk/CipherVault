using CipherVault.Cryptography.Abstractions;

namespace CipherVault.Cryptography.Modes;

/// <summary>Transforms complete CBC blocks with a caller-provided initialization vector.</summary>
public sealed class CbcMode : IBlockCipherMode
{
    private readonly ISymmetricCipher _cipher;
    private readonly byte[] _iv;

    public CbcMode(ISymmetricCipher cipher, ReadOnlySpan<byte> iv)
    {
        BlockSizeInBytes = BlockModeBuffers.GetBlockSize(cipher);
        if (iv.Length != BlockSizeInBytes)
        {
            throw new ArgumentException("The IV must have the same length as a cipher block.", nameof(iv));
        }

        _cipher = cipher;
        _iv = iv.ToArray();
    }

    public int BlockSizeInBytes { get; }

    public void EncryptBlocks(ReadOnlySpan<byte> input, Span<byte> output) => EncryptBlocks(input, output, _iv);

    internal void EncryptBlocks(ReadOnlySpan<byte> input, Span<byte> output, ReadOnlySpan<byte> previous)
    {
        BlockModeBuffers.Validate(input, output, BlockSizeInBytes);
        if (input.IsEmpty)
        {
            return;
        }

        Span<byte> mixed = BlockSizeInBytes <= 256
            ? stackalloc byte[BlockSizeInBytes]
            : new byte[BlockSizeInBytes];

        for (int offset = 0; offset < input.Length; offset += BlockSizeInBytes)
        {
            input.Slice(offset, BlockSizeInBytes).CopyTo(mixed);
            XorWithBlock(mixed, previous);
            Span<byte> ciphertext = output.Slice(offset, BlockSizeInBytes);
            _cipher.EncryptBlock(mixed, ciphertext);
            previous = ciphertext;
        }
    }

    public void DecryptBlocks(ReadOnlySpan<byte> input, Span<byte> output) => DecryptBlocks(input, output, _iv);

    internal void DecryptBlocks(ReadOnlySpan<byte> input, Span<byte> output, ReadOnlySpan<byte> previous)
    {
        BlockModeBuffers.Validate(input, output, BlockSizeInBytes);

        for (int offset = 0; offset < input.Length; offset += BlockSizeInBytes)
        {
            ReadOnlySpan<byte> ciphertext = input.Slice(offset, BlockSizeInBytes);
            Span<byte> plaintext = output.Slice(offset, BlockSizeInBytes);
            _cipher.DecryptBlock(ciphertext, plaintext);
            XorWithBlock(plaintext, previous);
            previous = ciphertext;
        }
    }

    private static void XorWithBlock(Span<byte> block, ReadOnlySpan<byte> mask)
    {
        for (int index = 0; index < block.Length; index++)
        {
            block[index] ^= mask[index];
        }
    }
}
