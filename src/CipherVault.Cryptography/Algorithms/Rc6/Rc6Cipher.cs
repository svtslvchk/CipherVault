using CipherVault.Cryptography.Abstractions;
using CipherVault.Cryptography.Primitives;

namespace CipherVault.Cryptography.Algorithms.Rc6;

public sealed class Rc6Cipher : ISymmetricCipher
{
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
        if (input.Length != BlockSizeInBytes)
        {
            throw new ArgumentException("The input must contain exactly one RC6 block.", nameof(input));
        }

        if (output.Length != BlockSizeInBytes)
        {
            throw new ArgumentException("The output must contain exactly one RC6 block.", nameof(output));
        }

        if (input.Overlaps(output))
        {
            throw new ArgumentException("The input and output buffers must be disjoint.", nameof(output));
        }

        const int wordSizeInBytes = sizeof(uint);
        uint a = WordConverter.ReadUInt32LittleEndian(input[..wordSizeInBytes]);
        uint b = WordConverter.ReadUInt32LittleEndian(input.Slice(wordSizeInBytes, wordSizeInBytes));
        uint c = WordConverter.ReadUInt32LittleEndian(input.Slice(2 * wordSizeInBytes, wordSizeInBytes));
        uint d = WordConverter.ReadUInt32LittleEndian(input[(3 * wordSizeInBytes)..]);

        b = ModularArithmetic.Add(b, _subkeys[0]);
        d = ModularArithmetic.Add(d, _subkeys[1]);

        const uint rotationMask = Rc6Parameters.WordSizeInBits - 1;
        for (int round = 1; round <= Rc6Parameters.RoundCount; round++)
        {
            uint t = WordRotations.RotateLeft(Rc6Primitives.Quadratic(b), Rc6Parameters.FixedRotationInBits);
            uint u = WordRotations.RotateLeft(Rc6Primitives.Quadratic(d), Rc6Parameters.FixedRotationInBits);
            int subkeyIndex = 2 * round;

            a = ModularArithmetic.Add(WordRotations.RotateLeft(a ^ t, (int)(u & rotationMask)), _subkeys[subkeyIndex]);
            c = ModularArithmetic.Add(WordRotations.RotateLeft(c ^ u, (int)(t & rotationMask)), _subkeys[subkeyIndex + 1]);

            (a, b, c, d) = (b, c, d, a);
        }

        a = ModularArithmetic.Add(a, _subkeys[^2]);
        c = ModularArithmetic.Add(c, _subkeys[^1]);

        WordConverter.WriteUInt32LittleEndian(a, output[..wordSizeInBytes]);
        WordConverter.WriteUInt32LittleEndian(b, output.Slice(wordSizeInBytes, wordSizeInBytes));
        WordConverter.WriteUInt32LittleEndian(c, output.Slice(2 * wordSizeInBytes, wordSizeInBytes));
        WordConverter.WriteUInt32LittleEndian(d, output[(3 * wordSizeInBytes)..]);
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        throw new NotImplementedException();
    }
}
