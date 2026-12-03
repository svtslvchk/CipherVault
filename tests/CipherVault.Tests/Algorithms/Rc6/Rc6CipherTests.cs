using CipherVault.Cryptography.Abstractions;
using CipherVault.Cryptography.Algorithms.Rc6;

namespace CipherVault.Tests.Algorithms.Rc6;

public sealed class Rc6CipherTests
{
    [Fact]
    public void EncryptBlock_MatchesPublishedZeroKeyVector()
    {
        byte[] key = new byte[16];
        byte[] plaintext = new byte[16];
        byte[] ciphertext = new byte[16];
        byte[] expected = Convert.FromHexString("8FC3A53656B1F778C129DF4E9848A41E");
        ISymmetricCipher cipher = new Rc6Cipher(key);

        cipher.EncryptBlock(plaintext, ciphertext);

        Assert.Equal(16, cipher.BlockSizeInBytes);
        Assert.Equal(key.Length, cipher.KeySizeInBytes);
        Assert.Equal(expected, ciphertext);
        Assert.Equal(new byte[16], plaintext);
    }

    [Fact]
    public void DecryptBlock_MatchesPublishedZeroKeyVector()
    {
        byte[] key = new byte[16];
        byte[] expected = new byte[16];
        byte[] ciphertext = Convert.FromHexString("8FC3A53656B1F778C129DF4E9848A41E");
        byte[] originalCiphertext = (byte[])ciphertext.Clone();
        byte[] plaintext = new byte[16];
        Array.Fill(plaintext, (byte)0xFF);
        ISymmetricCipher cipher = new Rc6Cipher(key);

        cipher.DecryptBlock(ciphertext, plaintext);

        Assert.Equal(expected, plaintext);
        Assert.Equal(originalCiphertext, ciphertext);
    }
}
