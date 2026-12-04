namespace CipherVault.Cryptography.Algorithms.MacGuffin;

internal static class MacGuffinRoundFunction
{
    internal static ushort Evaluate(ushort a, ushort b, ushort c, ushort k0, ushort k1, ushort k2)
    {
        ushort keyedA = (ushort)(a ^ k0);
        ushort keyedB = (ushort)(b ^ k1);
        ushort keyedC = (ushort)(c ^ k2);
        ushort result = 0;

        for (int boxIndex = 0; boxIndex < 8; boxIndex++)
        {
            byte input = MacGuffinPermutations.ExtractSBoxInput(boxIndex, keyedA, keyedB, keyedC);
            byte output = MacGuffinSBoxes.Substitute(boxIndex, input);
            result |= MacGuffinPermutations.PlaceSBoxOutput(boxIndex, output);
        }

        return result;
    }
}
