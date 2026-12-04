using CipherVault.Cryptography.Algorithms.MacGuffin;

namespace CipherVault.Tests.Algorithms.MacGuffin;

public sealed class MacGuffinBlockTransformTests
{
    [Fact]
    public void BlockTransforms_MatchReferenceWithZeroSchedule()
    {
        ushort[] plaintext = [0, 0, 0, 0];
        ushort[] ciphertext = [0x4676, 0xD30B, 0x3452, 0x98D1];

        AssertReferenceRoundTrip(plaintext, ciphertext, new ushort[96]);
    }

    [Fact]
    public void BlockTransforms_MatchReferenceWithDistinctSubkeysAcrossAllRounds()
    {
        ushort[] plaintext = [0x0123, 0x4567, 0x89AB, 0xCDEF];
        ushort[] ciphertext = [0x69C1, 0xB0E9, 0xD062, 0x5DEA];

        AssertReferenceRoundTrip(plaintext, ciphertext, CreateDistinctSchedule());
    }

    [Fact]
    public void BlockTransforms_MatchReferenceWithPartiallyFilledSchedule()
    {
        ushort[] plaintext = [0xFEDC, 0x8000, 0x0001, 0x1357];
        ushort[] ciphertext = [0x25FB, 0x1F3B, 0x9725, 0x1F27];
        ReadOnlySpan<ushort> initializedKeys = [0x8001, 0x4432, 0xFFFF, 0x0062, 0x9800, 0x1234];
        ushort[] roundKeys = new ushort[96];
        initializedKeys.CopyTo(roundKeys);

        AssertReferenceRoundTrip(plaintext, ciphertext, roundKeys);
    }

    [Fact]
    public void BlockTransforms_AreDeterministicAndPreserveTheSchedule()
    {
        ushort[] roundKeys = CreateDistinctSchedule();
        ushort[] originalKeys = (ushort[])roundKeys.Clone();
        ushort[] originalBlock = [0x1357, 0x9BDF, 0x2468, 0xACE0];
        ushort[] ciphertext = (ushort[])originalBlock.Clone();

        MacGuffinBlockTransform.EncryptBlock(ciphertext, roundKeys);
        Assert.Equal(originalKeys, roundKeys);

        ushort[] recovered = (ushort[])ciphertext.Clone();
        MacGuffinBlockTransform.DecryptBlock(recovered, roundKeys);
        Assert.Equal(originalKeys, roundKeys);
        Assert.Equal(originalBlock, recovered);

        MacGuffinBlockTransform.EncryptBlock(recovered, roundKeys);
        Assert.Equal(ciphertext, recovered);
        Assert.Equal(originalKeys, roundKeys);
    }

    [Theory]
    [InlineData(3, 95)]
    [InlineData(5, 97)]
    public void BlockTransforms_RejectInvalidBufferLengths(int blockLength, int keyWordCount)
    {
        ushort[] invalidBlock = new ushort[blockLength];
        ushort[] invalidKeys = new ushort[keyWordCount];
        ushort[] block = [0x0123, 0x4567, 0x89AB, 0xCDEF];
        ushort[] originalBlock = (ushort[])block.Clone();
        ushort[] roundKeys = new ushort[96];

        Assert.Throws<ArgumentException>("block", () => MacGuffinBlockTransform.EncryptBlock(invalidBlock, roundKeys));
        Assert.Throws<ArgumentException>("block", () => MacGuffinBlockTransform.DecryptBlock(invalidBlock, roundKeys));
        Assert.Throws<ArgumentException>("roundKeys", () => MacGuffinBlockTransform.EncryptBlock(block, invalidKeys));
        Assert.Equal(originalBlock, block);
        Assert.Throws<ArgumentException>("roundKeys", () => MacGuffinBlockTransform.DecryptBlock(block, invalidKeys));
        Assert.Equal(originalBlock, block);
    }

    [Fact]
    public void BlockTransforms_RejectOverlapWithoutChangingTheSchedule()
    {
        ushort[] roundKeys = CreateDistinctSchedule();
        ushort[] original = (ushort[])roundKeys.Clone();

        Assert.Throws<ArgumentException>("roundKeys", () =>
            MacGuffinBlockTransform.EncryptBlock(roundKeys.AsSpan(12, 4), roundKeys));
        Assert.Equal(original, roundKeys);
        Assert.Throws<ArgumentException>("roundKeys", () =>
            MacGuffinBlockTransform.DecryptBlock(roundKeys.AsSpan(12, 4), roundKeys));
        Assert.Equal(original, roundKeys);
    }

    private static void AssertReferenceRoundTrip(ushort[] plaintext, ushort[] ciphertext, ushort[] roundKeys)
    {
        ushort[] encrypted = (ushort[])plaintext.Clone();
        ushort[] decrypted = (ushort[])ciphertext.Clone();

        MacGuffinBlockTransform.EncryptBlock(encrypted, roundKeys);
        MacGuffinBlockTransform.DecryptBlock(decrypted, roundKeys);

        Assert.Equal(ciphertext, encrypted);
        Assert.Equal(plaintext, decrypted);
    }

    private static ushort[] CreateDistinctSchedule()
    {
        ushort[] roundKeys = new ushort[96];
        for (int index = 0; index < roundKeys.Length; index++)
        {
            roundKeys[index] = (ushort)(index * 0x0101);
        }

        return roundKeys;
    }
}
