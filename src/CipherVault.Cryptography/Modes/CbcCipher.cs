using System.Security.Cryptography;
using CipherVault.Cryptography.Abstractions;

namespace CipherVault.Cryptography.Modes;

public sealed class CbcCipher
{
    private readonly ISymmetricCipher _cipher;
    private readonly int _blockSize;

    public CbcCipher(ISymmetricCipher cipher)
    {
        _blockSize = BlockModeBuffers.GetBlockSize(cipher);
        _cipher = cipher;
    }

    public (byte[] Ciphertext, byte[] IV) Encrypt(ReadOnlySpan<byte> plaintext)
    {
        byte[] iv = RandomNumberGenerator.GetBytes(_blockSize);
        var paddedCipher = new PaddedBlockCipher(new CbcMode(_cipher, iv));
        return (paddedCipher.Encrypt(plaintext), iv);
    }

    public byte[] Decrypt(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> iv)
    {
        var paddedCipher = new PaddedBlockCipher(new CbcMode(_cipher, iv));
        return paddedCipher.Decrypt(ciphertext);
    }
}
