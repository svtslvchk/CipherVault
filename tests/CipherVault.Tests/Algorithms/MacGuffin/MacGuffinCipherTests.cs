using CipherVault.Cryptography.Abstractions;
using CipherVault.Cryptography.Algorithms.MacGuffin;

namespace CipherVault.Tests.Algorithms.MacGuffin;

public sealed class MacGuffinCipherTests
{
    [Fact]
    public void Cipher_ExposesMacGuffinSizesThroughTheInterface()
    {
        ISymmetricCipher cipher = new MacGuffinCipher(new byte[16]);

        Assert.Equal(8, cipher.BlockSizeInBytes);
        Assert.Equal(16, cipher.KeySizeInBytes);
    }

    [Fact]
    public void BlockOperations_RoundTripSeededBlocksAndReuseEachCipher()
    {
        var random = new Random(0x4D4347);
        var ciphertextRandom = new Random(0x435458);
        byte[] key = new byte[16];
        byte[] arbitraryCiphertext = new byte[8];

        for (int keyIndex = 0; keyIndex < 40; keyIndex++)
        {
            random.NextBytes(key);
            ISymmetricCipher cipher = new MacGuffinCipher(key);
            byte[][] plaintexts = new byte[3][];
            byte[][] ciphertexts = new byte[3][];

            for (int blockIndex = 0; blockIndex < plaintexts.Length; blockIndex++)
            {
                byte[] input = new byte[8];
                random.NextBytes(input);
                plaintexts[blockIndex] = (byte[])input.Clone();
                ciphertexts[blockIndex] = new byte[8];

                cipher.EncryptBlock(input, ciphertexts[blockIndex]);

                Assert.Equal(plaintexts[blockIndex], input);
            }

            byte[] output = new byte[8];
            for (int blockIndex = 0; blockIndex < ciphertexts.Length; blockIndex++)
            {
                byte[] input = (byte[])ciphertexts[blockIndex].Clone();

                cipher.DecryptBlock(input, output);

                Assert.Equal(plaintexts[blockIndex], output);
                Assert.Equal(ciphertexts[blockIndex], input);
            }

            cipher.EncryptBlock(plaintexts[0], output);
            Assert.Equal(ciphertexts[0], output);

            ciphertextRandom.NextBytes(arbitraryCiphertext);
            AssertCiphertextRoundTrip(cipher, arbitraryCiphertext);
        }
    }

    [Theory]
    [InlineData("00000000000000000000000000000000", "0000000000000000")]
    [InlineData("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFF")]
    public void BlockRoundTrip_RestoresFixedCiphertext(string keyHex, string ciphertextHex)
    {
        ISymmetricCipher cipher = new MacGuffinCipher(Convert.FromHexString(keyHex));

        AssertCiphertextRoundTrip(cipher, Convert.FromHexString(ciphertextHex));
    }

    [Fact]
    public void Constructor_PreservesTheKeyAndUsesTheScheduleCreatedAtConstruction()
    {
        byte[] key = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
        byte[] originalKey = (byte[])key.Clone();
        ISymmetricCipher cipher = new MacGuffinCipher(key);
        byte[] plaintext = Convert.FromHexString("0123456789ABCDEF");
        byte[] first = new byte[8];
        byte[] second = new byte[8];

        Assert.Equal(originalKey, key);
        cipher.EncryptBlock(plaintext, first);
        Assert.Equal(originalKey, key);

        Array.Fill(key, byte.MaxValue);
        cipher.EncryptBlock(plaintext, second);

        Assert.Equal(first, second);
    }

    [Theory]
    [InlineData(15)]
    [InlineData(17)]
    public void Constructor_RejectsInvalidKeyLength(int length)
    {
        byte[] key = new byte[length];

        Assert.Throws<ArgumentException>("key", () => new MacGuffinCipher(key));
    }

    [Theory]
    [InlineData(7, 8, "input")]
    [InlineData(9, 8, "input")]
    [InlineData(8, 7, "output")]
    [InlineData(8, 9, "output")]
    public void BlockOperations_RejectInvalidLengthsWithoutWriting(int inputLength, int outputLength, string parameter)
    {
        ISymmetricCipher cipher = new MacGuffinCipher(new byte[16]);
        byte[] input = new byte[inputLength];
        byte[] output = new byte[outputLength];
        Array.Fill(output, (byte)0xA5);
        byte[] originalOutput = (byte[])output.Clone();

        Assert.Throws<ArgumentException>(parameter, () => cipher.EncryptBlock(input, output));
        Assert.Equal(originalOutput, output);
        Assert.Throws<ArgumentException>(parameter, () => cipher.DecryptBlock(input, output));
        Assert.Equal(originalOutput, output);
    }

    [Fact]
    public void BlockOperations_RejectCoincidentAndPartiallyOverlappingBuffersWithoutWriting()
    {
        ISymmetricCipher cipher = new MacGuffinCipher(new byte[16]);
        byte[] buffer = Convert.FromHexString("001122334455667788");
        byte[] original = (byte[])buffer.Clone();

        for (int outputOffset = 0; outputOffset <= 1; outputOffset++)
        {
            Assert.Throws<ArgumentException>("output", () =>
                cipher.EncryptBlock(buffer.AsSpan(0, 8), buffer.AsSpan(outputOffset, 8)));
            Assert.Equal(original, buffer);
            Assert.Throws<ArgumentException>("output", () =>
                cipher.DecryptBlock(buffer.AsSpan(0, 8), buffer.AsSpan(outputOffset, 8)));
            Assert.Equal(original, buffer);
        }
    }

    private static void AssertCiphertextRoundTrip(ISymmetricCipher cipher, byte[] ciphertext)
    {
        byte[] original = (byte[])ciphertext.Clone();
        byte[] plaintext = new byte[8];
        byte[] recovered = new byte[8];
        Array.Fill(recovered, original[0] == 0 ? byte.MaxValue : (byte)0);

        cipher.DecryptBlock(ciphertext, plaintext);
        Assert.Equal(original, ciphertext);
        cipher.EncryptBlock(plaintext, recovered);

        Assert.Equal(original, recovered);
    }
}
