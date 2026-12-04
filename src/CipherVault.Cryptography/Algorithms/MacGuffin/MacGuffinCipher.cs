using CipherVault.Cryptography.Abstractions;
using CipherVault.Cryptography.Primitives;

namespace CipherVault.Cryptography.Algorithms.MacGuffin;

public sealed class MacGuffinCipher : ISymmetricCipher
{
    private const int BlockLength = MacGuffinBlockTransform.BlockWordCount * sizeof(ushort);

    private readonly ushort[] _roundKeys;

    public MacGuffinCipher(ReadOnlySpan<byte> key)
    {
        _roundKeys = MacGuffinKeyExpansion.ExpandKey(key);
    }

    public int BlockSizeInBytes => BlockLength;

    public int KeySizeInBytes => MacGuffinKeyExpansion.KeySizeInBytes;

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBuffers(input, output);
        Span<ushort> block = stackalloc ushort[MacGuffinBlockTransform.BlockWordCount];

        ReadBlock(input, block);
        MacGuffinBlockTransform.EncryptBlock(block, _roundKeys);
        WriteBlock(block, output);
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBuffers(input, output);
        Span<ushort> block = stackalloc ushort[MacGuffinBlockTransform.BlockWordCount];

        ReadBlock(input, block);
        MacGuffinBlockTransform.DecryptBlock(block, _roundKeys);
        WriteBlock(block, output);
    }

    private static void ValidateBuffers(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.Length != BlockLength)
        {
            throw new ArgumentException("The input must contain exactly one MacGuffin block.", nameof(input));
        }

        if (output.Length != BlockLength)
        {
            throw new ArgumentException("The output must contain exactly one MacGuffin block.", nameof(output));
        }

        if (input.Overlaps(output))
        {
            throw new ArgumentException("The input and output buffers must be disjoint.", nameof(output));
        }
    }

    private static void ReadBlock(ReadOnlySpan<byte> input, Span<ushort> block)
    {
        for (int word = 0; word < block.Length; word++)
        {
            block[word] = WordConverter.ReadUInt16LittleEndian(input.Slice(word * sizeof(ushort), sizeof(ushort)));
        }
    }

    private static void WriteBlock(ReadOnlySpan<ushort> block, Span<byte> output)
    {
        for (int word = 0; word < block.Length; word++)
        {
            WordConverter.WriteUInt16LittleEndian(block[word], output.Slice(word * sizeof(ushort), sizeof(ushort)));
        }
    }
}
