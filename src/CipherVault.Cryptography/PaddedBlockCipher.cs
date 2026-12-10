using CipherVault.Cryptography.Abstractions;
using CipherVault.Cryptography.Padding;

namespace CipherVault.Cryptography;

public sealed class PaddedBlockCipher
{
    private readonly IBlockCipherMode _mode;

    public PaddedBlockCipher(IBlockCipherMode mode)
    {
        ArgumentNullException.ThrowIfNull(mode);
        _mode = mode;
    }

    public byte[] Encrypt(ReadOnlySpan<byte> plaintext)
    {
        byte[] padded = Pkcs7Padding.Pad(plaintext, _mode.BlockSizeInBytes);
        byte[] ciphertext = new byte[padded.Length];
        _mode.EncryptBlocks(padded, ciphertext);
        return ciphertext;
    }

    public byte[] Decrypt(ReadOnlySpan<byte> ciphertext)
    {
        int blockSize = _mode.BlockSizeInBytes;
        if (ciphertext.IsEmpty || ciphertext.Length % blockSize != 0)
        {
            throw new ArgumentException("The ciphertext must contain one or more complete blocks.", nameof(ciphertext));
        }

        byte[] padded = new byte[ciphertext.Length];
        _mode.DecryptBlocks(ciphertext, padded);
        return Pkcs7Padding.Unpad(padded, blockSize);
    }
}
