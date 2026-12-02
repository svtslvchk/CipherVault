using CipherVault.Cryptography.Primitives;

namespace CipherVault.Tests.Primitives;

public sealed class WordConverterTests
{
    [Fact]
    public void UInt16Conversions_MatchBothByteOrdersWithinSlices()
    {
        const ushort value = 0x9234;
        byte[] buffer = [0xA5, 0x34, 0x92, 0x5A];
        Span<byte> word = buffer.AsSpan(1, sizeof(ushort));

        Assert.Equal(value, WordConverter.ReadUInt16LittleEndian(word));
        WordConverter.WriteUInt16BigEndian(value, word);
        Assert.Equal(new byte[] { 0xA5, 0x92, 0x34, 0x5A }, buffer);
        Assert.Equal(value, WordConverter.ReadUInt16BigEndian(word));

        WordConverter.WriteUInt16LittleEndian(value, word);
        Assert.Equal(new byte[] { 0xA5, 0x34, 0x92, 0x5A }, buffer);
    }

    [Fact]
    public void UInt32Conversions_MatchBothByteOrdersWithinSlices()
    {
        const uint value = 0x92345678u;
        byte[] buffer = [0xA5, 0x78, 0x56, 0x34, 0x92, 0x5A];
        Span<byte> word = buffer.AsSpan(1, sizeof(uint));

        Assert.Equal(value, WordConverter.ReadUInt32LittleEndian(word));
        WordConverter.WriteUInt32BigEndian(value, word);
        Assert.Equal(new byte[] { 0xA5, 0x92, 0x34, 0x56, 0x78, 0x5A }, buffer);
        Assert.Equal(value, WordConverter.ReadUInt32BigEndian(word));

        WordConverter.WriteUInt32LittleEndian(value, word);
        Assert.Equal(new byte[] { 0xA5, 0x78, 0x56, 0x34, 0x92, 0x5A }, buffer);
    }

    [Theory]
    [InlineData((byte)0x00, (ushort)0x0000, 0x00000000u)]
    [InlineData((byte)0xFF, ushort.MaxValue, uint.MaxValue)]
    public void Conversions_RoundTripWordsWithUniformBits(byte expectedByte, ushort value16, uint value32)
    {
        byte[] buffer16 = [0xA5, 0xA5];
        byte[] buffer32 = [0xA5, 0xA5, 0xA5, 0xA5];

        WordConverter.WriteUInt16LittleEndian(value16, buffer16);
        WordConverter.WriteUInt32LittleEndian(value32, buffer32);
        Assert.Equal(new byte[] { expectedByte, expectedByte }, buffer16);
        Assert.Equal(new byte[] { expectedByte, expectedByte, expectedByte, expectedByte }, buffer32);
        Assert.Equal(value16, WordConverter.ReadUInt16LittleEndian(buffer16));
        Assert.Equal(value32, WordConverter.ReadUInt32LittleEndian(buffer32));

        Array.Fill(buffer16, (byte)0xA5);
        Array.Fill(buffer32, (byte)0xA5);
        WordConverter.WriteUInt16BigEndian(value16, buffer16);
        WordConverter.WriteUInt32BigEndian(value32, buffer32);
        Assert.Equal(new byte[] { expectedByte, expectedByte }, buffer16);
        Assert.Equal(new byte[] { expectedByte, expectedByte, expectedByte, expectedByte }, buffer32);
        Assert.Equal(value16, WordConverter.ReadUInt16BigEndian(buffer16));
        Assert.Equal(value32, WordConverter.ReadUInt32BigEndian(buffer32));
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(1, 3)]
    [InlineData(3, 5)]
    public void Conversions_RejectWrongLengthsBeforeWriting(int length16, int length32)
    {
        byte[] buffer16 = new byte[length16];
        byte[] buffer32 = new byte[length32];
        Array.Fill(buffer16, (byte)0xA5);
        Array.Fill(buffer32, (byte)0xA5);
        byte[] original16 = (byte[])buffer16.Clone();
        byte[] original32 = (byte[])buffer32.Clone();

        Assert.Throws<ArgumentException>("source", () => WordConverter.ReadUInt16LittleEndian(buffer16));
        Assert.Throws<ArgumentException>("source", () => WordConverter.ReadUInt16BigEndian(buffer16));
        Assert.Throws<ArgumentException>("source", () => WordConverter.ReadUInt32LittleEndian(buffer32));
        Assert.Throws<ArgumentException>("source", () => WordConverter.ReadUInt32BigEndian(buffer32));

        Assert.Throws<ArgumentException>("destination", () => WordConverter.WriteUInt16LittleEndian(0x1234, buffer16));
        Assert.Equal(original16, buffer16);
        Assert.Throws<ArgumentException>("destination", () => WordConverter.WriteUInt16BigEndian(0x1234, buffer16));
        Assert.Equal(original16, buffer16);

        Assert.Throws<ArgumentException>("destination", () => WordConverter.WriteUInt32LittleEndian(0x12345678u, buffer32));
        Assert.Equal(original32, buffer32);
        Assert.Throws<ArgumentException>("destination", () => WordConverter.WriteUInt32BigEndian(0x12345678u, buffer32));
        Assert.Equal(original32, buffer32);
    }
}
