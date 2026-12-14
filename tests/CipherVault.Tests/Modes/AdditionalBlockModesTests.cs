using System.Security.Cryptography;
using CipherVault.Cryptography;
using CipherVault.Cryptography.Abstractions;
using CipherVault.Cryptography.Algorithms.MacGuffin;
using CipherVault.Cryptography.Algorithms.Rc6;
using CipherVault.Cryptography.Modes;

namespace CipherVault.Tests.Modes;

public sealed class AdditionalBlockModesTests
{
    private const string NistInitialVector = "000102030405060708090A0B0C0D0E0F";
    private const string FirstNistPlaintextBlock = "6BC1BEE22E409F96E93D7E117393172A";
    private const string SecondNistPlaintextBlock = "AE2D8A571E03AC9C9EB76FAC45AF8E51";
    private const string FirstNistEcbBlock = "3AD77BB40D7A3660A89ECAF32466EF97";
    private const string SecondNistEcbBlock = "F5D3D58503B9699DE785895A96FDBAAF";

    [Theory]
    [InlineData(BlockCipherMode.Cfb, NistInitialVector, "3B3FD92EB72DAD20333449F8E83CFB4AC8A64537A0B3A93FCDE3CDAD9F1CE58B")]
    [InlineData(BlockCipherMode.Ofb, NistInitialVector, "3B3FD92EB72DAD20333449F8E83CFB4A7789508D16918F03F53C52DAC54ED825")]
    [InlineData(BlockCipherMode.Ctr, "F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF", "874D6191B620E3261BEF6864990DB6CE9806F66B7970FDFF8617187BB9FFFDFF")]
    public void FeedbackAndCounterModes_MatchNistSp80038AVectors(BlockCipherMode name, string ivHex, string expectedHex)
    {
        using var cipher = new NistAes128();
        IBlockCipherMode mode = CreateMode(name, cipher, Convert.FromHexString(ivHex));

        VerifyVector(mode, Convert.FromHexString(FirstNistPlaintextBlock + SecondNistPlaintextBlock), expectedHex);
    }

    [Fact]
    public void Pcbc_FeedbackIncludesBothPreviousBlocks()
    {
        using var cipher = new NistAes128();
        byte[] iv = Convert.FromHexString(NistInitialVector);
        byte[] first = XorHex(FirstNistPlaintextBlock, NistInitialVector);
        byte[] second = XorHex(SecondNistPlaintextBlock, Convert.ToHexString(first), FirstNistEcbBlock);

        VerifyVector(new PcbcMode(cipher, iv), [.. first, .. second], FirstNistEcbBlock + SecondNistEcbBlock);
    }

    [Fact]
    public void RandomDelta_XorsBeforeEncryptionAndAdvancesBigEndianCounterModuloBlockSize()
    {
        using var cipher = new NistAes128();
        const string firstCounter = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE";
        const string secondCounter = "00000000000000000000000000000100";
        byte[] first = XorHex(FirstNistPlaintextBlock, firstCounter);
        byte[] second = XorHex(SecondNistPlaintextBlock, secondCounter);
        var mode = new RandomDeltaMode(cipher, Convert.FromHexString(firstCounter), 0x0102);

        VerifyVector(mode, [.. first, .. second], FirstNistEcbBlock + SecondNistEcbBlock);
    }

    [Fact]
    public void RandomDelta_RejectsZeroStepAndMessagesThatRepeatACounter()
    {
        var cipher = new MacGuffinCipher(new byte[16]);
        byte[] iv = new byte[cipher.BlockSizeInBytes];
        Assert.Throws<ArgumentOutOfRangeException>("delta", () => new RandomDeltaMode(cipher, iv, 0));
        var mode = new RandomDeltaMode(cipher, iv, 1UL << 63);
        byte[] tooLong = new byte[3 * iv.Length];
        Assert.Throws<ArgumentException>("input", () => mode.EncryptBlocks(tooLong, new byte[tooLong.Length]));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AdditionalModes_SupportBothCiphersAndTheCommonBufferContract(bool useRc6)
    {
        ISymmetricCipher cipher = useRc6 ? new Rc6Cipher(new byte[16]) : new MacGuffinCipher(new byte[16]);
        int blockSize = cipher.BlockSizeInBytes;
        byte[] plaintext = Enumerable.Range(1, 3 * blockSize - 1).Select(value => (byte)value).ToArray();

        foreach (BlockCipherMode name in new[] { BlockCipherMode.Pcbc, BlockCipherMode.Cfb, BlockCipherMode.Ofb,
            BlockCipherMode.Ctr, BlockCipherMode.RandomDelta })
        {
            byte[] iv = new byte[blockSize];
            IBlockCipherMode mode = CreateMode(name, cipher, iv);
            Assert.Equal(blockSize, mode.BlockSizeInBytes);
            Assert.Throws<ArgumentException>("iv", () => CreateMode(name, cipher, iv.AsSpan(1)));
            mode.EncryptBlocks([], []);
            mode.DecryptBlocks([], []);
            Assert.Throws<ArgumentException>("input", () => mode.EncryptBlocks(new byte[1], new byte[1]));
            Assert.Throws<ArgumentException>("output", () => mode.DecryptBlocks(iv, []));
            Assert.Throws<ArgumentException>("output", () => mode.EncryptBlocks(iv, iv));

            ulong? delta = name == BlockCipherMode.RandomDelta ? 0x0102UL : null;
            var padded = new PaddedBlockCipher(cipher, name, PaddingMode.ANSIX923, iv, delta);
            byte[] ciphertext = padded.Encrypt(plaintext);
            iv[0] = 0xA5;
            Assert.Equal(plaintext, padded.Decrypt(ciphertext));
            Assert.Equal(ciphertext, padded.Encrypt(plaintext));
            Assert.NotEqual(ciphertext, new PaddedBlockCipher(cipher, name, PaddingMode.ANSIX923, iv, delta)
                .Encrypt(plaintext));
        }
    }

    private static IBlockCipherMode CreateMode(BlockCipherMode name, ISymmetricCipher cipher, ReadOnlySpan<byte> iv) => name switch
    {
        BlockCipherMode.Pcbc => new PcbcMode(cipher, iv),
        BlockCipherMode.Cfb => new CfbMode(cipher, iv),
        BlockCipherMode.Ofb => new OfbMode(cipher, iv),
        BlockCipherMode.Ctr => new CtrMode(cipher, iv),
        BlockCipherMode.RandomDelta => new RandomDeltaMode(cipher, iv, 0x0102),
        _ => throw new ArgumentOutOfRangeException(nameof(name))
    };

    private static void VerifyVector(IBlockCipherMode mode, byte[] plaintext, string expectedHex)
    {
        byte[] expected = Convert.FromHexString(expectedHex);
        byte[] encrypted = new byte[plaintext.Length];
        byte[] recovered = new byte[plaintext.Length];
        mode.EncryptBlocks(plaintext, encrypted);
        mode.DecryptBlocks(expected, recovered);
        Assert.Equal(expected, encrypted);
        Assert.Equal(plaintext, recovered);
    }

    private static byte[] XorHex(string first, params string[] masks)
    {
        byte[] result = Convert.FromHexString(first);
        foreach (string hex in masks)
        {
            byte[] mask = Convert.FromHexString(hex);
            for (int index = 0; index < result.Length; index++)
            {
                result[index] ^= mask[index];
            }
        }

        return result;
    }

    private sealed class NistAes128 : ISymmetricCipher, IDisposable
    {
        private readonly Aes _aes = Aes.Create();

        public NistAes128()
        {
            _aes.Key = Convert.FromHexString("2B7E151628AED2A6ABF7158809CF4F3C");
        }

        public int BlockSizeInBytes => 16;
        public int KeySizeInBytes => 16;

        public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output) =>
            _aes.EncryptEcb(input, output, PaddingMode.None);

        public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output) =>
            _aes.DecryptEcb(input, output, PaddingMode.None);

        public void Dispose() => _aes.Dispose();
    }
}
