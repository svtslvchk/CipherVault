using CipherVault.Cryptography.Abstractions;
using CipherVault.Cryptography.Algorithms.Rc6;

namespace CipherVault.Tests.Algorithms.Rc6;

public sealed class Rc6CipherTests
{
    private const string ZeroBlock = "00000000000000000000000000000000";
    private const string PatternedBlock = "02132435465768798A9BACBDCEDFE0F1";

    public static TheoryData<string, string, string> PublishedVectors => new()
    {
        {
            "00000000000000000000000000000000",
            ZeroBlock,
            "8FC3A53656B1F778C129DF4E9848A41E"
        },
        {
            "0123456789ABCDEF0112233445566778",
            PatternedBlock,
            "524E192F4715C6231F51F6367EA43F18"
        },
        {
            "000000000000000000000000000000000000000000000000",
            ZeroBlock,
            "6CD61BCB190B30384E8A3F168690AE82"
        },
        {
            "0123456789ABCDEF0112233445566778899AABBCCDDEEFF0",
            PatternedBlock,
            "688329D019E505041E52E92AF95291D4"
        },
        {
            "0000000000000000000000000000000000000000000000000000000000000000",
            ZeroBlock,
            "8F5FBD0510D15FA893FA3FDA6E857EC2"
        },
        {
            "0123456789ABCDEF0112233445566778899AABBCCDDEEFF01032547698BADCFE",
            PatternedBlock,
            "C8241816F0D7E48920AD16A1674E5D48"
        }
    };

    [Theory]
    [MemberData(nameof(PublishedVectors))]
    public void EncryptBlock_MatchesPublishedVector(string keyHex, string plaintextHex, string ciphertextHex)
    {
        byte[] key = Convert.FromHexString(keyHex);
        byte[] plaintext = Convert.FromHexString(plaintextHex);
        byte[] originalPlaintext = (byte[])plaintext.Clone();
        byte[] expected = Convert.FromHexString(ciphertextHex);
        byte[] ciphertext = new byte[16];
        ISymmetricCipher cipher = new Rc6Cipher(key);

        cipher.EncryptBlock(plaintext, ciphertext);

        Assert.Equal(16, cipher.BlockSizeInBytes);
        Assert.Equal(key.Length, cipher.KeySizeInBytes);
        Assert.Equal(expected, ciphertext);
        Assert.Equal(originalPlaintext, plaintext);
    }

    [Theory]
    [MemberData(nameof(PublishedVectors))]
    public void DecryptBlock_MatchesPublishedVector(string keyHex, string plaintextHex, string ciphertextHex)
    {
        byte[] key = Convert.FromHexString(keyHex);
        byte[] ciphertext = Convert.FromHexString(ciphertextHex);
        byte[] originalCiphertext = (byte[])ciphertext.Clone();
        byte[] expected = Convert.FromHexString(plaintextHex);
        byte[] plaintext = new byte[16];
        Array.Fill(plaintext, (byte)0xFF);
        ISymmetricCipher cipher = new Rc6Cipher(key);

        cipher.DecryptBlock(ciphertext, plaintext);

        Assert.Equal(expected, plaintext);
        Assert.Equal(originalCiphertext, ciphertext);
    }
}
