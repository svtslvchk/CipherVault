using CipherVault.Cryptography.Primitives;

namespace CipherVault.Cryptography.Algorithms.Rc6;

internal static class Rc6Primitives
{
    internal static uint Quadratic(uint value)
    {
        uint factor = ModularArithmetic.Add(ModularArithmetic.Add(value, value), 1u);
        return ModularArithmetic.Multiply(value, factor);
    }
}
