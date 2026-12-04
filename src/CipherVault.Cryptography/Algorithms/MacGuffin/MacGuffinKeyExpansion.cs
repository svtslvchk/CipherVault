using CipherVault.Cryptography.Primitives;

namespace CipherVault.Cryptography.Algorithms.MacGuffin;

internal static class MacGuffinKeyExpansion
{
    private const int HalfKeySizeInBytes = MacGuffinBlockTransform.BlockWordCount * sizeof(ushort);
    internal const int KeySizeInBytes = 2 * HalfKeySizeInBytes;

    internal static ushort[] ExpandKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != KeySizeInBytes)
        {
            throw new ArgumentException("A MacGuffin key must contain exactly 16 bytes.", nameof(key));
        }

        ushort[] roundKeys = new ushort[MacGuffinBlockTransform.RoundKeyWordCount];
        MixKeyHalf(key[..HalfKeySizeInBytes], roundKeys);
        MixKeyHalf(key[HalfKeySizeInBytes..], roundKeys);
        return roundKeys;
    }

    private static void MixKeyHalf(ReadOnlySpan<byte> keyHalf, Span<ushort> roundKeys)
    {
        Span<ushort> block = stackalloc ushort[MacGuffinBlockTransform.BlockWordCount];
        for (int word = 0; word < block.Length; word++)
        {
            block[word] = WordConverter.ReadUInt16LittleEndian(keyHalf.Slice(word * sizeof(ushort), sizeof(ushort)));
        }

        for (int round = 0; round < MacGuffinBlockTransform.RoundCount; round++)
        {
            MacGuffinBlockTransform.EncryptBlock(block, roundKeys);

            int keyIndex = round * MacGuffinBlockTransform.WordsPerRoundKey;
            roundKeys[keyIndex] ^= block[0];
            roundKeys[keyIndex + 1] ^= block[1];
            roundKeys[keyIndex + 2] ^= block[2];
        }
    }
}
