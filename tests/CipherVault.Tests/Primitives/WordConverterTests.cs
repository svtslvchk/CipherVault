using CipherVault.Cryptography.Primitives;

namespace CipherVault.Tests.Primitives;

public sealed class WordConverterTests
{
    public static TheoryData<ushort, byte[], byte[]> UInt16Vectors => new()
    {
        { 0x1234, [0x34, 0x12], [0x12, 0x34] },
        { 0x0000, [0x00, 0x00], [0x00, 0x00] },
        { ushort.MaxValue, [0xFF, 0xFF], [0xFF, 0xFF] },
        { 0x8000, [0x00, 0x80], [0x80, 0x00] },
        { 0x0001, [0x01, 0x00], [0x00, 0x01] },
        { 0xBEEF, [0xEF, 0xBE], [0xBE, 0xEF] }
    };

    public static TheoryData<uint, byte[], byte[]> UInt32Vectors => new()
    {
        { 0x12345678u, [0x78, 0x56, 0x34, 0x12], [0x12, 0x34, 0x56, 0x78] },
        { 0x00000000u, [0x00, 0x00, 0x00, 0x00], [0x00, 0x00, 0x00, 0x00] },
        { uint.MaxValue, [0xFF, 0xFF, 0xFF, 0xFF], [0xFF, 0xFF, 0xFF, 0xFF] },
        { 0x80000000u, [0x00, 0x00, 0x00, 0x80], [0x80, 0x00, 0x00, 0x00] },
        { 0x00000001u, [0x01, 0x00, 0x00, 0x00], [0x00, 0x00, 0x00, 0x01] },
        { 0xDEADBEEFu, [0xEF, 0xBE, 0xAD, 0xDE], [0xDE, 0xAD, 0xBE, 0xEF] }
    };

    [Theory]
    [MemberData(nameof(UInt16Vectors))]
    public void UInt16Conversions_MatchVectorsInBothDirections(ushort value, byte[] littleEndian, byte[] bigEndian)
    {
        byte[] littleSource = (byte[])littleEndian.Clone();
        byte[] littleDestination = new byte[sizeof(ushort)];
        ushort littleWord = WordConverter.ReadUInt16LittleEndian(littleSource);

        Assert.Equal(value, littleWord);
        Assert.Equal(littleEndian, littleSource);
        WordConverter.WriteUInt16LittleEndian(littleWord, littleDestination);
        Assert.Equal(littleEndian, littleDestination);
        Assert.Equal(value, WordConverter.ReadUInt16LittleEndian(littleDestination));

        byte[] bigSource = (byte[])bigEndian.Clone();
        byte[] bigDestination = new byte[sizeof(ushort)];
        ushort bigWord = WordConverter.ReadUInt16BigEndian(bigSource);

        Assert.Equal(value, bigWord);
        Assert.Equal(bigEndian, bigSource);
        WordConverter.WriteUInt16BigEndian(bigWord, bigDestination);
        Assert.Equal(bigEndian, bigDestination);
        Assert.Equal(value, WordConverter.ReadUInt16BigEndian(bigDestination));
    }

    [Theory]
    [MemberData(nameof(UInt32Vectors))]
    public void UInt32Conversions_MatchVectorsInBothDirections(uint value, byte[] littleEndian, byte[] bigEndian)
    {
        byte[] littleSource = (byte[])littleEndian.Clone();
        byte[] littleDestination = new byte[sizeof(uint)];
        uint littleWord = WordConverter.ReadUInt32LittleEndian(littleSource);

        Assert.Equal(value, littleWord);
        Assert.Equal(littleEndian, littleSource);
        WordConverter.WriteUInt32LittleEndian(littleWord, littleDestination);
        Assert.Equal(littleEndian, littleDestination);
        Assert.Equal(value, WordConverter.ReadUInt32LittleEndian(littleDestination));

        byte[] bigSource = (byte[])bigEndian.Clone();
        byte[] bigDestination = new byte[sizeof(uint)];
        uint bigWord = WordConverter.ReadUInt32BigEndian(bigSource);

        Assert.Equal(value, bigWord);
        Assert.Equal(bigEndian, bigSource);
        WordConverter.WriteUInt32BigEndian(bigWord, bigDestination);
        Assert.Equal(bigEndian, bigDestination);
        Assert.Equal(value, WordConverter.ReadUInt32BigEndian(bigDestination));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(3)]
    public void UInt16Conversions_RejectInvalidBufferLength(int length)
    {
        byte[] buffer = new byte[length];
        Array.Fill(buffer, (byte)0xA5);
        byte[] original = (byte[])buffer.Clone();

        Assert.Throws<ArgumentException>("source", () => WordConverter.ReadUInt16LittleEndian(buffer));
        Assert.Throws<ArgumentException>("source", () => WordConverter.ReadUInt16BigEndian(buffer));

        Assert.Throws<ArgumentException>("destination", () => WordConverter.WriteUInt16LittleEndian(0x1234, buffer));
        Assert.Equal(original, buffer);
        Assert.Throws<ArgumentException>("destination", () => WordConverter.WriteUInt16BigEndian(0x1234, buffer));
        Assert.Equal(original, buffer);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(5)]
    public void UInt32Conversions_RejectInvalidBufferLength(int length)
    {
        byte[] buffer = new byte[length];
        Array.Fill(buffer, (byte)0xA5);
        byte[] original = (byte[])buffer.Clone();

        Assert.Throws<ArgumentException>("source", () => WordConverter.ReadUInt32LittleEndian(buffer));
        Assert.Throws<ArgumentException>("source", () => WordConverter.ReadUInt32BigEndian(buffer));

        Assert.Throws<ArgumentException>("destination", () => WordConverter.WriteUInt32LittleEndian(0x12345678u, buffer));
        Assert.Equal(original, buffer);
        Assert.Throws<ArgumentException>("destination", () => WordConverter.WriteUInt32BigEndian(0x12345678u, buffer));
        Assert.Equal(original, buffer);
    }
}
