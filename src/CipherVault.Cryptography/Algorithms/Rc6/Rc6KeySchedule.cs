using CipherVault.Cryptography.Primitives;

namespace CipherVault.Cryptography.Algorithms.Rc6;

internal static class Rc6KeySchedule
{
    internal static uint[] ExpandKey(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (Rc6Parameters.KeySize128InBytes
            or Rc6Parameters.KeySize192InBytes
            or Rc6Parameters.KeySize256InBytes))
        {
            throw new ArgumentException("RC6 keys must contain 16, 24, or 32 bytes.", nameof(key));
        }

        Span<uint> keyWords = stackalloc uint[key.Length / sizeof(uint)];
        for (int index = 0; index < keyWords.Length; index++)
        {
            keyWords[index] = WordConverter.ReadUInt32LittleEndian(key.Slice(index * sizeof(uint), sizeof(uint)));
        }

        uint[] subkeys = new uint[Rc6Parameters.SubkeyCount];
        subkeys[0] = Rc6Parameters.P32;
        for (int index = 1; index < subkeys.Length; index++)
        {
            subkeys[index] = ModularArithmetic.Add(subkeys[index - 1], Rc6Parameters.Q32);
        }

        uint a = 0;
        uint b = 0;
        int subkeyIndex = 0;
        int wordIndex = 0;
        int iterations = 3 * Math.Max(keyWords.Length, subkeys.Length);
        const uint rotationMask = Rc6Parameters.WordSizeInBits - 1;

        for (int iteration = 0; iteration < iterations; iteration++)
        {
            uint sum = ModularArithmetic.Add(a, b);
            a = WordRotations.RotateLeft(ModularArithmetic.Add(subkeys[subkeyIndex], sum), 3);
            subkeys[subkeyIndex] = a;

            sum = ModularArithmetic.Add(a, b);
            b = WordRotations.RotateLeft(ModularArithmetic.Add(keyWords[wordIndex], sum), (int)(sum & rotationMask));
            keyWords[wordIndex] = b;

            subkeyIndex = (subkeyIndex + 1) % subkeys.Length;
            wordIndex = (wordIndex + 1) % keyWords.Length;
        }

        return subkeys;
    }
}
