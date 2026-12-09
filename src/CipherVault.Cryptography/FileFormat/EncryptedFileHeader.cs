using System.Buffers.Binary;

namespace CipherVault.Cryptography.FileFormat;

public sealed class EncryptedFileHeader
{
    public const byte CurrentVersion = 1;
    public const int SaltSizeInBytes = 32;
    public const int AuthenticationTagSizeInBytes = 32;

    private const int VersionOffset = 4;
    private const int AlgorithmOffset = 5;
    private const int ModeOffset = 6;
    private const int KeySizeOffset = 7;
    private const int SaltOffset = 8;
    private const int IvOffset = SaltOffset + SaltSizeInBytes;
    private const int MaxHeaderSize = IvOffset + 16 + sizeof(long);

    private static ReadOnlySpan<byte> Magic => "CVLT"u8;

    private readonly byte[] _salt;
    private readonly byte[] _iv;

    public EncryptedFileHeader(
        FileEncryptionAlgorithm algorithm,
        FileEncryptionMode mode,
        int keySizeInBytes,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> iv,
        long ciphertextLength)
    {
        int blockSize = GetBlockSize(algorithm);
        if (blockSize == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm));
        }

        if (mode != FileEncryptionMode.Cbc)
        {
            throw new ArgumentOutOfRangeException(nameof(mode));
        }

        bool validKeySize = algorithm == FileEncryptionAlgorithm.Rc6
            ? keySizeInBytes is 16 or 24 or 32
            : keySizeInBytes == 16;
        if (!validKeySize)
        {
            throw new ArgumentOutOfRangeException(nameof(keySizeInBytes));
        }

        if (salt.Length != SaltSizeInBytes)
        {
            throw new ArgumentException("The salt must contain 32 bytes.", nameof(salt));
        }

        if (iv.Length != blockSize)
        {
            throw new ArgumentException("The IV length must match the algorithm's block size.", nameof(iv));
        }

        long maxCiphertextLength = long.MaxValue - GetHeaderSize(blockSize) - AuthenticationTagSizeInBytes;
        if (ciphertextLength <= 0 || ciphertextLength % blockSize != 0 || ciphertextLength > maxCiphertextLength)
        {
            throw new ArgumentOutOfRangeException(nameof(ciphertextLength));
        }

        Algorithm = algorithm;
        Mode = mode;
        KeySizeInBytes = keySizeInBytes;
        CiphertextLength = ciphertextLength;
        _salt = salt.ToArray();
        _iv = iv.ToArray();
    }

    public byte Version => CurrentVersion;
    public FileEncryptionAlgorithm Algorithm { get; }
    public FileEncryptionMode Mode { get; }
    public int KeySizeInBytes { get; }
    public long CiphertextLength { get; }

    public ReadOnlySpan<byte> Salt => _salt;
    public ReadOnlySpan<byte> Iv => _iv;

    public byte[] Serialize()
    {
        byte[] bytes = new byte[GetHeaderSize(_iv.Length)];
        Magic.CopyTo(bytes);
        bytes[VersionOffset] = Version;
        bytes[AlgorithmOffset] = (byte)Algorithm;
        bytes[ModeOffset] = (byte)Mode;
        bytes[KeySizeOffset] = (byte)KeySizeInBytes;
        Salt.CopyTo(bytes.AsSpan(SaltOffset));
        Iv.CopyTo(bytes.AsSpan(IvOffset));
        BinaryPrimitives.WriteInt64BigEndian(bytes.AsSpan(IvOffset + _iv.Length), CiphertextLength);

        return bytes;
    }

    public static EncryptedFileHeader Deserialize(ReadOnlySpan<byte> bytes)
    {
        int blockSize = ReadBlockSize(bytes);
        if (bytes.Length != GetHeaderSize(blockSize))
        {
            throw new InvalidDataException("Incorrect CipherVault header length.");
        }

        return Decode(bytes, blockSize);
    }

    public static EncryptedFileHeader ReadFileHeader(Stream source)
    {
        ArgumentNullException.ThrowIfNull(source);

        Span<byte> bytes = stackalloc byte[MaxHeaderSize];
        ReadHeaderBytes(source, bytes[..IvOffset]);
        int blockSize = ReadBlockSize(bytes[..IvOffset]);
        int headerSize = GetHeaderSize(blockSize);
        ReadHeaderBytes(source, bytes[IvOffset..headerSize]);

        return DecodeFileHeader(source, bytes[..headerSize], blockSize);
    }

    internal static async Task<(EncryptedFileHeader Header, ReadOnlyMemory<byte> Bytes)> ReadFileHeaderAsync(Stream source, CancellationToken cancellationToken)
    {
        byte[] bytes = new byte[MaxHeaderSize];
        await ReadHeaderBytesAsync(source, bytes.AsMemory(0, IvOffset), cancellationToken).ConfigureAwait(false);
        int blockSize = ReadBlockSize(bytes.AsSpan(0, IvOffset));
        int headerSize = GetHeaderSize(blockSize);
        await ReadHeaderBytesAsync(source, bytes.AsMemory(IvOffset, headerSize - IvOffset), cancellationToken)
            .ConfigureAwait(false);

        return (DecodeFileHeader(source, bytes.AsSpan(0, headerSize), blockSize), bytes.AsMemory(0, headerSize));
    }

    private static EncryptedFileHeader DecodeFileHeader(Stream source, ReadOnlySpan<byte> bytes, int blockSize)
    {
        EncryptedFileHeader header = Decode(bytes, blockSize);
        if (source.CanSeek && source.Length - source.Position != header.CiphertextLength + AuthenticationTagSizeInBytes)
        {
            throw new InvalidDataException("The file length does not match the ciphertext length and authentication tag.");
        }

        return header;
    }

    private static async Task ReadHeaderBytesAsync(Stream source, Memory<byte> destination, CancellationToken cancellationToken)
    {
        int count = await source.ReadAtLeastAsync(
            destination, destination.Length, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
        if (count != destination.Length)
        {
            throw new InvalidDataException("The CipherVault header is incomplete.");
        }
    }

    private static EncryptedFileHeader Decode(ReadOnlySpan<byte> bytes, int blockSize)
    {
        try
        {
            return new EncryptedFileHeader(
                (FileEncryptionAlgorithm)bytes[AlgorithmOffset],
                (FileEncryptionMode)bytes[ModeOffset],
                bytes[KeySizeOffset],
                bytes[SaltOffset..IvOffset],
                bytes.Slice(IvOffset, blockSize),
                BinaryPrimitives.ReadInt64BigEndian(bytes[(IvOffset + blockSize)..]));
        }
        catch (ArgumentException exception)
        {
            throw new InvalidDataException("The CipherVault header contains invalid parameters.", exception);
        }
    }

    private static int ReadBlockSize(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < SaltOffset)
        {
            throw new InvalidDataException("The CipherVault header is incomplete.");
        }

        if (!bytes[..VersionOffset].SequenceEqual(Magic))
        {
            throw new InvalidDataException("Invalid CipherVault file signature.");
        }

        if (bytes[VersionOffset] != CurrentVersion)
        {
            throw new InvalidDataException("Unsupported CipherVault file version.");
        }

        int blockSize = GetBlockSize((FileEncryptionAlgorithm)bytes[AlgorithmOffset]);
        if (blockSize == 0)
        {
            throw new InvalidDataException("Unknown CipherVault file algorithm.");
        }

        return blockSize;
    }

    private static void ReadHeaderBytes(Stream source, Span<byte> destination)
    {
        if (source.ReadAtLeast(destination, destination.Length, throwOnEndOfStream: false) != destination.Length)
        {
            throw new InvalidDataException("The CipherVault header is incomplete.");
        }
    }

    internal static int GetBlockSize(FileEncryptionAlgorithm algorithm) => algorithm switch
    {
        FileEncryptionAlgorithm.Rc6 => 16,
        FileEncryptionAlgorithm.MacGuffin => 8,
        _ => 0
    };

    private static int GetHeaderSize(int blockSize) => IvOffset + blockSize + sizeof(long);
}
