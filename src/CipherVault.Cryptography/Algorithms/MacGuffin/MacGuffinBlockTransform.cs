namespace CipherVault.Cryptography.Algorithms.MacGuffin;

internal static class MacGuffinBlockTransform
{
    internal const int BlockWordCount = 4;
    internal const int RoundCount = 32;
    internal const int WordsPerRoundKey = 3;
    internal const int RoundKeyWordCount = RoundCount * WordsPerRoundKey;

    internal static void EncryptBlock(Span<ushort> block, ReadOnlySpan<ushort> roundKeys)
    {
        ValidateBuffers(block, roundKeys);
        ushort left = block[0], a = block[1], b = block[2], c = block[3];

        for (int round = 0; round < RoundCount; round++)
        {
            int keyIndex = round * WordsPerRoundKey;
            ushort mixed = MacGuffinRoundFunction.Evaluate(
                a, b, c, roundKeys[keyIndex], roundKeys[keyIndex + 1], roundKeys[keyIndex + 2]);

            (left, a, b, c) = (a, b, c, (ushort)(left ^ mixed));
        }

        block[0] = left;
        block[1] = a;
        block[2] = b;
        block[3] = c;
    }

    internal static void DecryptBlock(Span<ushort> block, ReadOnlySpan<ushort> roundKeys)
    {
        ValidateBuffers(block, roundKeys);
        ushort left = block[0], a = block[1], b = block[2], c = block[3];

        for (int round = RoundCount - 1; round >= 0; round--)
        {
            int keyIndex = round * WordsPerRoundKey;
            ushort mixed = MacGuffinRoundFunction.Evaluate(
                left, a, b, roundKeys[keyIndex], roundKeys[keyIndex + 1], roundKeys[keyIndex + 2]);

            (left, a, b, c) = ((ushort)(c ^ mixed), left, a, b);
        }

        block[0] = left;
        block[1] = a;
        block[2] = b;
        block[3] = c;
    }

    private static void ValidateBuffers(ReadOnlySpan<ushort> block, ReadOnlySpan<ushort> roundKeys)
    {
        if (block.Length != BlockWordCount)
        {
            throw new ArgumentException("A MacGuffin block must contain exactly four words.", nameof(block));
        }

        if (roundKeys.Length != RoundKeyWordCount)
        {
            throw new ArgumentException("The MacGuffin key schedule must contain exactly 96 words.", nameof(roundKeys));
        }

        if (block.Overlaps(roundKeys))
        {
            throw new ArgumentException("The block and the key schedule must be disjoint.", nameof(roundKeys));
        }
    }
}
