using CipherVault.Cryptography.Abstractions;

namespace CipherVault.Cryptography.Modes;

public sealed class RandomDeltaMode : IBlockCipherMode
{
    private readonly ISymmetricCipher _cipher;
    private readonly byte[] _initialCounter;
    private readonly ulong _delta;

    public RandomDeltaMode(ISymmetricCipher cipher, ReadOnlySpan<byte> iv, ulong delta)
    {
        BlockSizeInBytes = BlockModeBuffers.GetBlockSize(cipher);
        ArgumentOutOfRangeException.ThrowIfZero(delta);
        if (BlockSizeInBytes < sizeof(ulong) && delta >> (BlockSizeInBytes * 8) != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(delta), "The step must fit in a cipher block.");
        }

        _cipher = cipher;
        _initialCounter = BlockModeBuffers.CopyIv(iv, BlockSizeInBytes);
        _delta = delta;
    }

    public int BlockSizeInBytes { get; }

    public void EncryptBlocks(ReadOnlySpan<byte> input, Span<byte> output) => Transform(input, output, encrypt: true);

    public void DecryptBlocks(ReadOnlySpan<byte> input, Span<byte> output) => Transform(input, output, encrypt: false);

    private void Transform(ReadOnlySpan<byte> input, Span<byte> output, bool encrypt)
    {
        int blockSize = BlockSizeInBytes;
        BlockModeBuffers.Validate(input, output, blockSize);
        BigEndianCounter.ValidateBlockCount(input, blockSize, _delta);

        Span<byte> counter = blockSize <= 256 ? stackalloc byte[blockSize] : new byte[blockSize];
        Span<byte> mixed = blockSize <= 256 ? stackalloc byte[blockSize] : new byte[blockSize];
        _initialCounter.CopyTo(counter);

        for (int offset = 0; offset < input.Length; offset += blockSize)
        {
            ReadOnlySpan<byte> source = input.Slice(offset, blockSize);
            Span<byte> destination = output.Slice(offset, blockSize);
            if (encrypt)
            {
                BlockModeBuffers.Xor(source, counter, mixed);
                _cipher.EncryptBlock(mixed, destination);
            }
            else
            {
                _cipher.DecryptBlock(source, mixed);
                BlockModeBuffers.Xor(mixed, counter, destination);
            }

            BigEndianCounter.Advance(counter, _delta);
        }
    }
}
