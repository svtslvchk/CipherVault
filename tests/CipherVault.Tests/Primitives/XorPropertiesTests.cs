using CipherVault.Cryptography.Primitives;

namespace CipherVault.Tests.Primitives;

public sealed class XorPropertiesTests
{
    private static readonly uint[] Words =
    [
        0x00000000u,
        0x00000001u,
        0xFFFFFFFFu,
        0x80000000u,
        0x7FFFFFFFu,
        0xAAAAAAAAu,
        0x55555555u,
        0x12345678u,
        0xDEADBEEFu
    ];

    public static IEnumerable<object[]> SingleWords =>
        from word in Words
        select new object[] { word };

    public static IEnumerable<object[]> WordPairs =>
        from a in Words
        from b in Words
        select new object[] { a, b };

    public static IEnumerable<object[]> WordTriples =>
        from a in Words
        from b in Words
        from c in Words
        select new object[] { a, b, c };

    [Theory]
    [MemberData(nameof(WordPairs))]
    public void Xor_IsCommutative(uint a, uint b)
    {
        Assert.Equal(a ^ b, b ^ a);
    }

    [Theory]
    [MemberData(nameof(WordTriples))]
    public void Xor_IsAssociative(uint a, uint b, uint c)
    {
        Assert.Equal((a ^ b) ^ c, a ^ (b ^ c));
    }

    [Theory]
    [MemberData(nameof(SingleWords))]
    public void Xor_WithZero_PreservesWord(uint a)
    {
        Assert.Equal(a, a ^ 0u);
    }

    [Theory]
    [MemberData(nameof(SingleWords))]
    public void Xor_WithSameWord_ReturnsZero(uint a)
    {
        Assert.Equal(0u, a ^ a);
    }

    [Theory]
    [MemberData(nameof(WordPairs))]
    public void Xor_WithSameOperandTwice_RestoresWord(uint a, uint b)
    {
        Assert.Equal(a, (a ^ b) ^ b);
    }

    [Theory]
    [MemberData(nameof(WordTriples))]
    public void Xor_CancelsCommonOperand(uint a, uint b, uint c)
    {
        Assert.Equal(b ^ c, (a ^ b) ^ (a ^ c));
    }

    [Theory]
    [MemberData(nameof(WordTriples))]
    public void And_DistributesOverXor(uint a, uint b, uint c)
    {
        Assert.Equal(a & (b ^ c), (a & b) ^ (a & c));
    }

    [Theory]
    [MemberData(nameof(SingleWords))]
    public void Xor_WithAllBitsSet_ComplementsWord(uint a)
    {
        Assert.Equal(~a, a ^ uint.MaxValue);
    }

    [Theory]
    [InlineData(0x7u, 0x1u, 0x6u, 0x8u)]
    [InlineData(0x1u, 0x1u, 0x0u, 0x2u)]
    [InlineData(uint.MaxValue, 0x1u, 0xFFFFFFFEu, 0x0u)]
    public void Xor_DiffersFromModularAdditionInExamplesWithCarry(
        uint a, uint b, uint expectedXor, uint expectedSum)
    {
        uint xor = a ^ b;
        uint sum = ModularArithmetic.Add(a, b);

        Assert.Equal(expectedXor, xor);
        Assert.Equal(expectedSum, sum);
        Assert.NotEqual(xor, sum);
    }

    [Theory]
    [InlineData(0xF0u, 0x0Fu, 0xFFu)]
    [InlineData(0xAAAAAAAAu, 0x55555555u, uint.MaxValue)]
    [InlineData(0x80000000u, 0x7FFFFFFFu, uint.MaxValue)]
    [InlineData(0x0u, 0xDEADBEEFu, 0xDEADBEEFu)]
    public void Xor_MatchesModularAdditionWhenSetBitsDoNotOverlap(uint a, uint b, uint expected)
    {
        Assert.Equal(0u, a & b);
        Assert.Equal(expected, a ^ b);
        Assert.Equal(expected, ModularArithmetic.Add(a, b));
    }

    [Fact]
    public void Xor_IsCommutativeAndReversibleForEveryBytePair()
    {
        for (uint a = 0; a <= byte.MaxValue; a++)
        {
            for (uint b = 0; b <= byte.MaxValue; b++)
            {
                uint result = a ^ b;

                Assert.Equal(b ^ a, result);
                Assert.Equal(a, result ^ b);
            }
        }
    }
}
