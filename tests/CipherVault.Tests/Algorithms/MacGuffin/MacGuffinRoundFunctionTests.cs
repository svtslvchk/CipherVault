using CipherVault.Cryptography.Algorithms.MacGuffin;

namespace CipherVault.Tests.Algorithms.MacGuffin;

public sealed class MacGuffinRoundFunctionTests
{
    [Fact]
    public void Evaluate_ReturnsC86EForZeroRegistersAndSubkeys()
    {
        Assert.Equal((ushort)0xC86E, MacGuffinRoundFunction.Evaluate(0, 0, 0, 0, 0, 0));
    }

    [Theory]
    [InlineData((ushort)0x1234, (ushort)0xABCD, (ushort)0x0F0F, (ushort)0x1111, (ushort)0x2222, (ushort)0x3333, (ushort)0x6ABA)]
    [InlineData((ushort)0xFFFF, (ushort)0xFFFF, (ushort)0xFFFF, (ushort)0x0000, (ushort)0x0000, (ushort)0x0000, (ushort)0xEDAF)]
    [InlineData((ushort)0x8000, (ushort)0x0001, (ushort)0x8001, (ushort)0x0001, (ushort)0x8000, (ushort)0x0010, (ushort)0xBE7E)]
    public void Evaluate_MatchesIndependentlyCalculatedResult(
        ushort a, ushort b, ushort c, ushort k0, ushort k1, ushort k2, ushort expected)
    {
        Assert.Equal(expected, MacGuffinRoundFunction.Evaluate(a, b, c, k0, k1, k2));
    }

    [Fact]
    public void Evaluate_ReturnsTheSameResultAfterAnUnrelatedCall()
    {
        ushort first = MacGuffinRoundFunction.Evaluate(0xABCD, 0x9876, 0x4000, 0x8001, 0x0000, 0x5555);

        MacGuffinRoundFunction.Evaluate(0, 0, 0, 0, 0, 0);

        Assert.Equal(first, MacGuffinRoundFunction.Evaluate(0xABCD, 0x9876, 0x4000, 0x8001, 0x0000, 0x5555));
    }

    [Fact]
    public void Evaluate_WithSubkeysMatchesPreXoredRegistersWithZeroSubkeys()
    {
        const ushort a = 0x2468;
        const ushort b = 0xEF01;
        const ushort c = 0xA5A5;
        const ushort k0 = 0x0001;
        const ushort k1 = 0xFFFF;
        const ushort k2 = 0x55AA;
        ushort preXored = MacGuffinRoundFunction.Evaluate((ushort)(a ^ k0), (ushort)(b ^ k1), (ushort)(c ^ k2), 0, 0, 0);

        Assert.Equal(preXored, MacGuffinRoundFunction.Evaluate(a, b, c, k0, k1, k2));
    }
}
