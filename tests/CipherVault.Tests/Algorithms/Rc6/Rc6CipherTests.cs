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

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void BlockRoundTrip_RestoresInputForEverySupportedKeySize(int keySize)
    {
        var random = new Random(0x5EED);
        byte[] key = new byte[keySize];
        byte[] block = new byte[16];
        random.NextBytes(key);
        random.NextBytes(block);

        AssertRoundTrip(new Rc6Cipher(key), block);
    }

    [Fact]
    public void BlockRoundTrip_RestoresAllOnesBlockWithAllOnesKey()
    {
        byte[] key = new byte[32];
        byte[] block = new byte[16];
        Array.Fill(key, byte.MaxValue);
        Array.Fill(block, byte.MaxValue);

        AssertRoundTrip(new Rc6Cipher(key), block);
    }

    [Theory]
    [InlineData(15)]
    [InlineData(17)]
    public void BlockOperations_RejectInvalidInputLengthWithoutWriting(int inputLength)
    {
        ISymmetricCipher cipher = new Rc6Cipher(new byte[16]);
        byte[] input = new byte[inputLength];
        byte[] output = new byte[16];
        Array.Fill(output, (byte)0xA5);

        Assert.Throws<ArgumentException>("input", () => cipher.EncryptBlock(input, output));
        Assert.All(output, value => Assert.Equal((byte)0xA5, value));
        Assert.Throws<ArgumentException>("input", () => cipher.DecryptBlock(input, output));
        Assert.All(output, value => Assert.Equal((byte)0xA5, value));
    }

    [Theory]
    [InlineData(15)]
    [InlineData(17)]
    public void BlockOperations_RejectInvalidOutputLengthWithoutWriting(int outputLength)
    {
        ISymmetricCipher cipher = new Rc6Cipher(new byte[16]);
        byte[] input = new byte[16];
        byte[] output = new byte[outputLength];
        Array.Fill(output, (byte)0xA5);

        Assert.Throws<ArgumentException>("output", () => cipher.EncryptBlock(input, output));
        Assert.All(output, value => Assert.Equal((byte)0xA5, value));
        Assert.Throws<ArgumentException>("output", () => cipher.DecryptBlock(input, output));
        Assert.All(output, value => Assert.Equal((byte)0xA5, value));
    }

    [Fact]
    public void BlockOperations_ReuseOneInstanceAcrossDifferentBlocks()
    {
        byte[] key = Convert.FromHexString("00112233445566778899AABBCCDDEEFF1021324354657687");
        ISymmetricCipher cipher = new Rc6Cipher(key);
        byte[][] blocks =
        [
            Convert.FromHexString("000102030405060708090A0B0C0D0E0F"),
            Convert.FromHexString("FFEEDDCCBBAA99887766554433221100"),
            Convert.FromHexString("80402010080402010102040810204080")
        ];
        byte[][] ciphertexts = new byte[blocks.Length][];

        for (int index = 0; index < blocks.Length; index++)
        {
            ciphertexts[index] = new byte[16];
            cipher.EncryptBlock(blocks[index], ciphertexts[index]);
        }

        byte[] recovered = new byte[16];
        for (int index = 0; index < blocks.Length; index++)
        {
            cipher.DecryptBlock(ciphertexts[index], recovered);
            Assert.Equal(blocks[index], recovered);
        }

        byte[] repeatedCiphertext = new byte[16];
        cipher.EncryptBlock(blocks[0], repeatedCiphertext);

        Assert.Equal(ciphertexts[0], repeatedCiphertext);
    }

    private static void AssertRoundTrip(ISymmetricCipher cipher, byte[] plaintext)
    {
        byte[] expected = (byte[])plaintext.Clone();
        byte[] ciphertext = new byte[16];
        byte[] recovered = new byte[16];

        cipher.EncryptBlock(plaintext, ciphertext);
        cipher.DecryptBlock(ciphertext, recovered);

        Assert.Equal(expected, recovered);
    }
}
