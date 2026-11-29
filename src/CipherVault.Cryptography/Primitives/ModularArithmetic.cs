namespace CipherVault.Cryptography.Primitives;

public static class ModularArithmetic
{
    public static uint Add(uint left, uint right) => unchecked(left + right);

    public static uint Subtract(uint left, uint right) => unchecked(left - right);

    public static uint Multiply(uint left, uint right) => unchecked(left * right);
}
