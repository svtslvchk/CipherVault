using CipherVault.Cryptography.Abstractions;
using CipherVault.Cryptography.Primitives;

namespace CipherVault.Cryptography.Algorithms.Rc6;

public sealed class Rc6Cipher : ISymmetricCipher
{
    private const int WordSizeInBytes = sizeof(uint);
    private const uint RotationMask = Rc6Parameters.WordSizeInBits - 1;

    private readonly uint[] _subkeys;

    public Rc6Cipher(ReadOnlySpan<byte> key)
    {
        _subkeys = Rc6KeySchedule.ExpandKey(key);
        KeySizeInBytes = key.Length;
    }

    public int BlockSizeInBytes => Rc6Parameters.BlockSizeInBytes;

    public int KeySizeInBytes { get; }

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBuffers(input, output);
        var (a, b, c, d) = ReadBlock(input);

        b = ModularArithmetic.Add(b, _subkeys[0]);
        d = ModularArithmetic.Add(d, _subkeys[1]);

        for (int round = 1; round <= Rc6Parameters.RoundCount; round++)
        {
            uint t = WordRotations.RotateLeft(Rc6Primitives.Quadratic(b), Rc6Parameters.FixedRotationInBits);
            uint u = WordRotations.RotateLeft(Rc6Primitives.Quadratic(d), Rc6Parameters.FixedRotationInBits);
            int subkeyIndex = 2 * round;

            a = ModularArithmetic.Add(WordRotations.RotateLeft(a ^ t, (int)(u & RotationMask)), _subkeys[subkeyIndex]);
            c = ModularArithmetic.Add(WordRotations.RotateLeft(c ^ u, (int)(t & RotationMask)), _subkeys[subkeyIndex + 1]);

            (a, b, c, d) = (b, c, d, a);
        }

        a = ModularArithmetic.Add(a, _subkeys[^2]);
        c = ModularArithmetic.Add(c, _subkeys[^1]);

        WriteBlock(output, a, b, c, d);
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBuffers(input, output);
        var (a, b, c, d) = ReadBlock(input);

        c = ModularArithmetic.Subtract(c, _subkeys[^1]);
        a = ModularArithmetic.Subtract(a, _subkeys[^2]);

        for (int round = Rc6Parameters.RoundCount; round >= 1; round--)
        {
            (a, b, c, d) = (d, a, b, c);

            uint t = WordRotations.RotateLeft(Rc6Primitives.Quadratic(b), Rc6Parameters.FixedRotationInBits);
            uint u = WordRotations.RotateLeft(Rc6Primitives.Quadratic(d), Rc6Parameters.FixedRotationInBits);
            int subkeyIndex = 2 * round;

            c = WordRotations.RotateRight(ModularArithmetic.Subtract(c, _subkeys[subkeyIndex + 1]), (int)(t & RotationMask)) ^ u;
            a = WordRotations.RotateRight(ModularArithmetic.Subtract(a, _subkeys[subkeyIndex]), (int)(u & RotationMask)) ^ t;
        }

        d = ModularArithmetic.Subtract(d, _subkeys[1]);
        b = ModularArithmetic.Subtract(b, _subkeys[0]);

        WriteBlock(output, a, b, c, d);
    }

    private static void ValidateBuffers(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.Length != Rc6Parameters.BlockSizeInBytes)
        {
            throw new ArgumentException("The input must contain exactly one RC6 block.", nameof(input));
        }

        if (output.Length != Rc6Parameters.BlockSizeInBytes)
        {
            throw new ArgumentException("The output must contain exactly one RC6 block.", nameof(output));
        }

        if (input.Overlaps(output))
        {
            throw new ArgumentException("The input and output buffers must be disjoint.", nameof(output));
        }
    }

    private static (uint, uint, uint, uint) ReadBlock(ReadOnlySpan<byte> input)
    {
        return (
            WordConverter.ReadUInt32LittleEndian(input[..WordSizeInBytes]),
            WordConverter.ReadUInt32LittleEndian(input.Slice(WordSizeInBytes, WordSizeInBytes)),
            WordConverter.ReadUInt32LittleEndian(input.Slice(2 * WordSizeInBytes, WordSizeInBytes)),
            WordConverter.ReadUInt32LittleEndian(input[(3 * WordSizeInBytes)..]));
    }

    private static void WriteBlock(Span<byte> output, uint a, uint b, uint c, uint d)
    {
        WordConverter.WriteUInt32LittleEndian(a, output[..WordSizeInBytes]);
        WordConverter.WriteUInt32LittleEndian(b, output.Slice(WordSizeInBytes, WordSizeInBytes));
        WordConverter.WriteUInt32LittleEndian(c, output.Slice(2 * WordSizeInBytes, WordSizeInBytes));
        WordConverter.WriteUInt32LittleEndian(d, output[(3 * WordSizeInBytes)..]);
    }
}
