using System.Buffers.Binary;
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

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void UInt16Conversions_RoundTripEveryWord(bool littleEndian)
    {
        Span<byte> buffer = stackalloc byte[sizeof(ushort)];
        for (int candidate = 0; candidate <= ushort.MaxValue; candidate++)
        {
            ushort value = (ushort)candidate;
            if (littleEndian)
            {
                WordConverter.WriteUInt16LittleEndian(value, buffer);
                Assert.Equal(value, BinaryPrimitives.ReadUInt16LittleEndian(buffer));
                Assert.Equal(value, WordConverter.ReadUInt16LittleEndian(buffer));
            }
            else
            {
                WordConverter.WriteUInt16BigEndian(value, buffer);
                Assert.Equal(value, BinaryPrimitives.ReadUInt16BigEndian(buffer));
                Assert.Equal(value, WordConverter.ReadUInt16BigEndian(buffer));
            }
        }
    }

    [Fact]
    public void UInt32Conversions_MatchReferenceForDeterministicSamples()
    {
        AssertUInt32MatchesReference(0x00000000u);
        AssertUInt32MatchesReference(0x00000001u);
        AssertUInt32MatchesReference(0x7FFFFFFFu);
        AssertUInt32MatchesReference(0x80000000u);
        AssertUInt32MatchesReference(0xFFFFFFFFu);

        var random = new Random(0x715EED);
        for (int sample = 0; sample < 1024; sample++)
        {
            AssertUInt32MatchesReference((uint)random.NextInt64(0, (long)uint.MaxValue + 1));
        }
    }

    [Fact]
    public void Conversions_OnlyAccessTheSuppliedSlices()
    {
        byte[] buffer = [0xA5, 0xCC, 0xCC, 0xCC, 0xCC, 0x5A];
        Span<byte> word16 = buffer.AsSpan(2, sizeof(ushort));
        Span<byte> word32 = buffer.AsSpan(1, sizeof(uint));

        WordConverter.WriteUInt16LittleEndian(0x1234, word16);
        Assert.Equal(new byte[] { 0xA5, 0xCC, 0x34, 0x12, 0xCC, 0x5A }, buffer);
        Assert.Equal((ushort)0x1234, WordConverter.ReadUInt16LittleEndian(word16));

        WordConverter.WriteUInt16BigEndian(0x1234, word16);
        Assert.Equal(new byte[] { 0xA5, 0xCC, 0x12, 0x34, 0xCC, 0x5A }, buffer);
        Assert.Equal((ushort)0x1234, WordConverter.ReadUInt16BigEndian(word16));

        WordConverter.WriteUInt32LittleEndian(0x12345678u, word32);
        Assert.Equal(new byte[] { 0xA5, 0x78, 0x56, 0x34, 0x12, 0x5A }, buffer);
        Assert.Equal(0x12345678u, WordConverter.ReadUInt32LittleEndian(word32));

        WordConverter.WriteUInt32BigEndian(0x12345678u, word32);
        Assert.Equal(new byte[] { 0xA5, 0x12, 0x34, 0x56, 0x78, 0x5A }, buffer);
        Assert.Equal(0x12345678u, WordConverter.ReadUInt32BigEndian(word32));
    }

    private static void AssertUInt32MatchesReference(uint value)
    {
        Span<byte> expected = stackalloc byte[sizeof(uint)];
        Span<byte> actual = stackalloc byte[sizeof(uint)];

        BinaryPrimitives.WriteUInt32LittleEndian(expected, value);
        uint littleEndian = WordConverter.ReadUInt32LittleEndian(expected);
        Assert.Equal(value, littleEndian);
        WordConverter.WriteUInt32LittleEndian(littleEndian, actual);
        Assert.Equal(value, BinaryPrimitives.ReadUInt32LittleEndian(actual));
        Assert.Equal(value, WordConverter.ReadUInt32LittleEndian(actual));

        BinaryPrimitives.WriteUInt32BigEndian(expected, value);
        uint bigEndian = WordConverter.ReadUInt32BigEndian(expected);
        Assert.Equal(value, bigEndian);
        WordConverter.WriteUInt32BigEndian(bigEndian, actual);
        Assert.Equal(value, BinaryPrimitives.ReadUInt32BigEndian(actual));
        Assert.Equal(value, WordConverter.ReadUInt32BigEndian(actual));
    }
}
