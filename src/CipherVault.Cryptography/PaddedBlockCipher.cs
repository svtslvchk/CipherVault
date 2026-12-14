using System.Security.Cryptography;
using CipherVault.Cryptography.Abstractions;
using CipherVault.Cryptography.Modes;
using CipherVault.Cryptography.Padding;

namespace CipherVault.Cryptography;

public sealed class PaddedBlockCipher
{
    private readonly IBlockCipherMode _mode;
    private readonly PaddingMode _padding;

    public PaddedBlockCipher(IBlockCipherMode mode) : this(mode, PaddingMode.PKCS7)
    {
    }

    public PaddedBlockCipher(IBlockCipherMode mode, PaddingMode padding)
    {
        ArgumentNullException.ThrowIfNull(mode);
        BlockPadding.ValidateMode(padding);
        _mode = mode;
        _padding = padding;
    }

    public PaddedBlockCipher(
        ISymmetricCipher cipher,
        BlockCipherMode mode,
        PaddingMode padding = PaddingMode.PKCS7,
        ReadOnlySpan<byte> iv = default,
        ulong? delta = null) : this(CreateMode(cipher, mode, iv, delta), padding)
    {
    }

    public byte[] Encrypt(ReadOnlySpan<byte> plaintext)
    {
        byte[] padded = BlockPadding.Pad(plaintext, _mode.BlockSizeInBytes, _padding);
        byte[] ciphertext = new byte[padded.Length];
        _mode.EncryptBlocks(padded, ciphertext);
        return ciphertext;
    }

    public byte[] Decrypt(ReadOnlySpan<byte> ciphertext) => Decrypt(ciphertext, originalLength: null);

    public byte[] Decrypt(ReadOnlySpan<byte> ciphertext, int? originalLength)
    {
        int blockSize = _mode.BlockSizeInBytes;
        if ((ciphertext.IsEmpty && _padding != PaddingMode.Zeros) || ciphertext.Length % blockSize != 0)
        {
            throw new ArgumentException("The ciphertext must contain one or more complete blocks.", nameof(ciphertext));
        }

        byte[] padded = new byte[ciphertext.Length];
        _mode.DecryptBlocks(ciphertext, padded);
        return BlockPadding.Unpad(padded, blockSize, _padding, originalLength);
    }

    private static IBlockCipherMode CreateMode(
        ISymmetricCipher cipher, BlockCipherMode mode, ReadOnlySpan<byte> iv, ulong? delta)
    {
        if (mode == BlockCipherMode.Ecb && !iv.IsEmpty)
        {
            throw new ArgumentException("ECB does not use an IV.", nameof(iv));
        }

        if (mode != BlockCipherMode.RandomDelta && delta.HasValue)
        {
            throw new ArgumentException("Only Random Delta takes a counter step.", nameof(delta));
        }

        return mode switch
        {
            BlockCipherMode.Ecb => new EcbMode(cipher),
            BlockCipherMode.Cbc => new CbcMode(cipher, iv),
            BlockCipherMode.Pcbc => new PcbcMode(cipher, iv),
            BlockCipherMode.Cfb => new CfbMode(cipher, iv),
            BlockCipherMode.Ofb => new OfbMode(cipher, iv),
            BlockCipherMode.Ctr => new CtrMode(cipher, iv),
            BlockCipherMode.RandomDelta => new RandomDeltaMode(cipher, iv, delta
                ?? throw new ArgumentNullException(nameof(delta))),
            _ => throw new ArgumentOutOfRangeException(nameof(mode))
        };
    }
}
