namespace CipherVault.Cryptography.Abstractions;

/// <summary>Transforms complete blocks without padding.</summary>
/// <remarks>
/// Input and output must be disjoint, have equal lengths, and contain a whole number of blocks.
/// Empty buffers represent a sequence of zero blocks.
/// </remarks>
public interface IBlockCipherMode
{
    /// <summary>Gets the underlying cipher's fixed positive block size in bytes.</summary>
    int BlockSizeInBytes { get; }

    void EncryptBlocks(ReadOnlySpan<byte> input, Span<byte> output);

    void DecryptBlocks(ReadOnlySpan<byte> input, Span<byte> output);
}
