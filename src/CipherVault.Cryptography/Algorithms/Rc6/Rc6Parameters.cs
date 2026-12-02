namespace CipherVault.Cryptography.Algorithms.Rc6;

internal static class Rc6Parameters
{
    internal const int WordSizeInBits = 32;
    internal const int BlockSizeInBytes = 4 * sizeof(uint);
    internal const int RoundCount = 20;
    internal const int SubkeyCount = 2 * (RoundCount + 2);

    internal const int KeySize128InBytes = 16;
    internal const int KeySize192InBytes = 24;
    internal const int KeySize256InBytes = 32;

    internal const int FixedRotationInBits = 5;
    internal const uint P32 = 0xB7E15163u;
    internal const uint Q32 = 0x9E3779B9u;
}
