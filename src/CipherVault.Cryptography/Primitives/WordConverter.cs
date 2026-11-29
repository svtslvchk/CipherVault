namespace CipherVault.Cryptography.Primitives;

public static class WordConverter
{
    public static ushort ReadUInt16LittleEndian(ReadOnlySpan<byte> source)
    {
        ValidateBufferLength(source.Length, sizeof(ushort), nameof(source));

        return (ushort)(source[0] | (source[1] << 8));
    }

    public static void WriteUInt16LittleEndian(ushort value, Span<byte> destination)
    {
        ValidateBufferLength(destination.Length, sizeof(ushort), nameof(destination));

        destination[0] = (byte)(value & 0xFFu);
        destination[1] = (byte)(((uint)value >> 8) & 0xFFu);
    }

    public static ushort ReadUInt16BigEndian(ReadOnlySpan<byte> source)
    {
        ValidateBufferLength(source.Length, sizeof(ushort), nameof(source));

        return (ushort)((source[0] << 8) | source[1]);
    }

    public static void WriteUInt16BigEndian(ushort value, Span<byte> destination)
    {
        ValidateBufferLength(destination.Length, sizeof(ushort), nameof(destination));

        destination[0] = (byte)(((uint)value >> 8) & 0xFFu);
        destination[1] = (byte)(value & 0xFFu);
    }

    public static uint ReadUInt32LittleEndian(ReadOnlySpan<byte> source)
    {
        ValidateBufferLength(source.Length, sizeof(uint), nameof(source));

        return (uint)source[0]
            | ((uint)source[1] << 8)
            | ((uint)source[2] << 16)
            | ((uint)source[3] << 24);
    }

    public static void WriteUInt32LittleEndian(uint value, Span<byte> destination)
    {
        ValidateBufferLength(destination.Length, sizeof(uint), nameof(destination));

        destination[0] = (byte)(value & 0xFFu);
        destination[1] = (byte)((value >> 8) & 0xFFu);
        destination[2] = (byte)((value >> 16) & 0xFFu);
        destination[3] = (byte)((value >> 24) & 0xFFu);
    }

    public static uint ReadUInt32BigEndian(ReadOnlySpan<byte> source)
    {
        ValidateBufferLength(source.Length, sizeof(uint), nameof(source));

        return ((uint)source[0] << 24)
            | ((uint)source[1] << 16)
            | ((uint)source[2] << 8)
            | (uint)source[3];
    }

    public static void WriteUInt32BigEndian(uint value, Span<byte> destination)
    {
        ValidateBufferLength(destination.Length, sizeof(uint), nameof(destination));

        destination[0] = (byte)((value >> 24) & 0xFFu);
        destination[1] = (byte)((value >> 16) & 0xFFu);
        destination[2] = (byte)((value >> 8) & 0xFFu);
        destination[3] = (byte)(value & 0xFFu);
    }

    private static void ValidateBufferLength(int length, int expectedLength, string parameterName)
    {
        if (length != expectedLength)
        {
            throw new ArgumentException($"Buffer must contain exactly {expectedLength} bytes.", parameterName);
        }
    }
}
