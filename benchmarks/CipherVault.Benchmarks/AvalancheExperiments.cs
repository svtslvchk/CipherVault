using System.Numerics;
using CipherVault.Cryptography.Abstractions;

namespace CipherVault.Benchmarks;

internal static class AvalancheExperiments
{
    private const int SamplesPerVariant = 1024;
    private const int KeyBytes = 16;
    private const int MaxBlockBytes = 16;

    internal static AvalancheResult[] Run(CipherVariant[] variants)
    {
        var results = new List<AvalancheResult>();
        foreach (CipherVariant variant in variants)
        {
            var random = new Random(0x9501);
            byte[] key = new byte[KeyBytes];
            byte[] input = new byte[MaxBlockBytes];
            byte[] baselineCiphertext = new byte[MaxBlockBytes];
            byte[] changedCiphertext = new byte[MaxBlockBytes];
            int blockBits = variant.CreateCipher(key).BlockSizeInBytes * 8;
            var plaintextResults = new AvalancheSample[SamplesPerVariant];
            var keyResults = new AvalancheSample[SamplesPerVariant];
            for (int index = 0; index < SamplesPerVariant; index++)
            {
                random.NextBytes(key);
                random.NextBytes(input);
                ISymmetricCipher cipher = variant.CreateCipher(key);
                int blockSize = cipher.BlockSizeInBytes;
                Span<byte> plaintext = input.AsSpan(0, blockSize);
                Span<byte> baseline = baselineCiphertext.AsSpan(0, blockSize);
                Span<byte> changed = changedCiphertext.AsSpan(0, blockSize);
                cipher.EncryptBlock(plaintext, baseline);

                int plaintextBit = index % blockBits;
                FlipBit(plaintext, plaintextBit);
                cipher.EncryptBlock(plaintext, changed);
                plaintextResults[index] = new AvalancheSample(plaintextBit, Distance(baseline, changed));
                FlipBit(plaintext, plaintextBit);

                int keyBit = index % (KeyBytes * 8);
                FlipBit(key, keyBit);
                variant.CreateCipher(key).EncryptBlock(plaintext, changed);
                keyResults[index] = new AvalancheSample(keyBit, Distance(baseline, changed));
            }

            results.Add(new AvalancheResult(variant.Name, "plaintext", blockBits, KeyBytes * 8, plaintextResults));
            results.Add(new AvalancheResult(variant.Name, "key", blockBits, KeyBytes * 8, keyResults));
        }

        return results.ToArray();
    }

    private static void FlipBit(Span<byte> bytes, int bit) => bytes[bit / 8] ^= (byte)(1 << (bit % 8));

    private static int Distance(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
    {
        int distance = 0;
        for (int index = 0; index < left.Length; index++)
        {
            distance += BitOperations.PopCount((uint)(left[index] ^ right[index]));
        }

        return distance;
    }
}

internal sealed record AvalancheResult(string Algorithm, string ChangedInput, int BlockBits, int KeyBits, AvalancheSample[] Samples);

internal readonly record struct AvalancheSample(int FlippedBit, int ChangedBits);
