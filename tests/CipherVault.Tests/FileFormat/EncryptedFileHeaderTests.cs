using System.Buffers.Binary;
using System.IO;
using CipherVault.Cryptography.FileFormat;

namespace CipherVault.Tests.FileFormat;

public sealed class EncryptedFileHeaderTests
{
    private const string Rc6HeaderHex =
        "43564C5401010118" +
        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F" +
        "A0A1A2A3A4A5A6A7A8A9AAABACADAEAF" +
        "0000000000010200";

    private const string MacGuffinHeaderHex =
        "43564C5401020110" +
        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F" +
        "A0A1A2A3A4A5A6A7" +
        "0000000000010200";

    [Fact]
    public void Serialize_WritesTheExactRc6HeaderFromItsFields()
    {
        byte[] salt = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();
        byte[] iv = Enumerable.Range(0xA0, 16).Select(value => (byte)value).ToArray();
        var header = new EncryptedFileHeader(FileEncryptionAlgorithm.Rc6, FileEncryptionMode.Cbc, 24, salt, iv, 0x010200);

        Assert.Equal(Convert.FromHexString(Rc6HeaderHex), header.Serialize());
    }

    [Theory]
    [InlineData(Rc6HeaderHex, FileEncryptionAlgorithm.Rc6, 24, 16)]
    [InlineData(MacGuffinHeaderHex, FileEncryptionAlgorithm.MacGuffin, 16, 8)]
    public void Deserialize_ReadsAllFieldsAndRoundTrips(
        string hex, FileEncryptionAlgorithm algorithm, int keySize, int ivLength)
    {
        byte[] bytes = Convert.FromHexString(hex);

        EncryptedFileHeader header = EncryptedFileHeader.Deserialize(bytes);

        Assert.Equal((byte)1, header.Version);
        Assert.Equal(algorithm, header.Algorithm);
        Assert.Equal(FileEncryptionMode.Cbc, header.Mode);
        Assert.Equal(keySize, header.KeySizeInBytes);
        Assert.Equal(0x010200L, header.CiphertextLength);
        Assert.Equal(Enumerable.Range(0, 32).Select(value => (byte)value).ToArray(), header.Salt.ToArray());
        Assert.Equal(Enumerable.Range(0xA0, ivLength).Select(value => (byte)value).ToArray(), header.Iv.ToArray());
        Assert.Equal(bytes, header.Serialize());
    }

    [Theory]
    [InlineData(0, (byte)0)]
    [InlineData(4, (byte)2)]
    [InlineData(5, (byte)0xFF)]
    [InlineData(6, (byte)0xFF)]
    [InlineData(7, (byte)24)]
    public void Deserialize_RejectsInvalidMagicVersionIdsAndKeySize(int offset, byte invalidValue)
    {
        byte[] bytes = Convert.FromHexString(MacGuffinHeaderHex);
        bytes[offset] = invalidValue;

        Assert.Throws<InvalidDataException>(() => EncryptedFileHeader.Deserialize(bytes));
    }

    [Fact]
    public void Constructor_RejectsIncorrectSaltAndIvSizes()
    {
        Assert.Throws<ArgumentException>("salt", () => new EncryptedFileHeader(
            FileEncryptionAlgorithm.Rc6, FileEncryptionMode.Cbc, 16, new byte[31], new byte[16], 16));

        Assert.Throws<ArgumentException>("iv", () => new EncryptedFileHeader(
            FileEncryptionAlgorithm.Rc6, FileEncryptionMode.Cbc, 32, new byte[32], new byte[8], 16));

        Assert.Throws<ArgumentException>("iv", () => new EncryptedFileHeader(
            FileEncryptionAlgorithm.MacGuffin, FileEncryptionMode.Cbc, 16, new byte[32], new byte[16], 8));
    }

    [Fact]
    public void Deserialize_RejectsTruncatedAndOverlongHeaders()
    {
        byte[] bytes = Convert.FromHexString(Rc6HeaderHex);
        byte[] overlong = [.. bytes, 0];

        Assert.Throws<InvalidDataException>(() => EncryptedFileHeader.Deserialize(bytes.AsSpan(0, 7)));
        Assert.Throws<InvalidDataException>(() => EncryptedFileHeader.Deserialize(bytes.AsSpan(0, bytes.Length - 1)));
        Assert.Throws<InvalidDataException>(() => EncryptedFileHeader.Deserialize(overlong));

        using var incompleteStream = new MemoryStream(bytes, 0, bytes.Length - 1);
        Assert.Throws<InvalidDataException>(() => EncryptedFileHeader.ReadFileHeader(incompleteStream));
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-8L)]
    [InlineData(9L)]
    [InlineData(long.MaxValue - 7)]
    public void Deserialize_RejectsInvalidCiphertextLengths(long length)
    {
        byte[] bytes = Convert.FromHexString(MacGuffinHeaderHex);
        BinaryPrimitives.WriteInt64BigEndian(bytes.AsSpan(48), length);

        Assert.Throws<InvalidDataException>(() => EncryptedFileHeader.Deserialize(bytes));
    }

    [Fact]
    public void ReadFileHeader_LeavesTheStreamAtTheFirstCiphertextByte()
    {
        byte[] bytes = Convert.FromHexString(MacGuffinHeaderHex);
        BinaryPrimitives.WriteInt64BigEndian(bytes.AsSpan(48), 8);
        using var stream = new MemoryStream([.. bytes, 0xB7, .. new byte[7 + 32]]);

        EncryptedFileHeader header = EncryptedFileHeader.ReadFileHeader(stream);

        Assert.Equal(8L, header.CiphertextLength);
        Assert.Equal((long)bytes.Length, stream.Position);
        Assert.Equal(0xB7, stream.ReadByte());
    }

    [Fact]
    public void ReadFileHeader_RejectsADeclaredLengthThatDoesNotMatchTheFile()
    {
        byte[] bytes = Convert.FromHexString(MacGuffinHeaderHex);
        BinaryPrimitives.WriteInt64BigEndian(bytes.AsSpan(48), 1L << 48);
        using var undersized = new MemoryStream(bytes);
        Assert.Throws<InvalidDataException>(() => EncryptedFileHeader.ReadFileHeader(undersized));

        BinaryPrimitives.WriteInt64BigEndian(bytes.AsSpan(48), 8);
        using var oversized = new MemoryStream([.. bytes, .. new byte[8 + 32 + 1]]);
        Assert.Throws<InvalidDataException>(() => EncryptedFileHeader.ReadFileHeader(oversized));
    }
}
