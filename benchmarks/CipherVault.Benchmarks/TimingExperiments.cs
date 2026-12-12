using System.Diagnostics;
using CipherVault.Cryptography.Abstractions;

namespace CipherVault.Benchmarks;

internal static class TimingExperiments
{
    private const int Repetitions = 9;
    private const double MinimumWarmUpSeconds = 0.250;
    private const double TargetSampleSeconds = 0.075;
    private static readonly int[] DataSizes = [1024, 64 * 1024, 1024 * 1024, 10 * 1024 * 1024];

    internal static TimingResult[] Run(CipherVariant[] variants)
    {
        TimingCase[] cases = PrepareCases(variants);
        TimingResult[] results = cases.Select(test => new TimingResult(
            test.Algorithm, test.Operation, test.KeyBits, test.DataBytes, WarmUp(test.Execute), new double[Repetitions])).ToArray();

        var orderRandom = new Random(0x9502);
        int[] order = Enumerable.Range(0, cases.Length).ToArray();
        for (int repetition = 0; repetition < Repetitions; repetition++)
        {
            orderRandom.Shuffle(order.AsSpan());
            foreach (int index in order)
            {
                TimingResult result = results[index];
                result.ElapsedSeconds[repetition] = Measure(cases[index].Execute, result.IterationsPerSample);
            }
        }

        return results;
    }

    private static TimingCase[] PrepareCases(CipherVariant[] variants)
    {
        var random = new Random(0x9500);
        byte[] keyMaterial = new byte[32];
        random.NextBytes(keyMaterial);
        byte[][] plaintexts = DataSizes.Select(size =>
        {
            byte[] data = new byte[size];
            random.NextBytes(data);
            return data;
        }).ToArray();

        var cases = new List<TimingCase>();
        foreach (CipherVariant variant in variants)
        {
            foreach (int keyLength in variant.KeySizesInBytes)
            {
                byte[] key = keyMaterial[..keyLength];
                cases.Add(new TimingCase(variant.Name, "key_expansion", keyLength * 8, 0,
                    iterations => ExpandKeys(variant.ExpandKey, key, iterations)));
            }

            ISymmetricCipher cipher = variant.CreateCipher(keyMaterial[..16]);
            int blockSize = cipher.BlockSizeInBytes;
            BlockTransform encrypt = cipher.EncryptBlock;
            BlockTransform decrypt = cipher.DecryptBlock;
            foreach (byte[] plaintext in plaintexts)
            {
                byte[] ciphertext = new byte[plaintext.Length];
                byte[] restored = new byte[plaintext.Length];
                TransformBlocks(encrypt, plaintext, ciphertext, blockSize, iterations: 1);
                TransformBlocks(decrypt, ciphertext, restored, blockSize, iterations: 1);
                if (!plaintext.AsSpan().SequenceEqual(restored))
                {
                    throw new InvalidOperationException($"{variant.Name} did not restore the {plaintext.Length}-byte sample.");
                }

                cases.Add(new TimingCase(variant.Name, "encryption", 128, plaintext.Length,
                    iterations => TransformBlocks(encrypt, plaintext, ciphertext, blockSize, iterations)));
                cases.Add(new TimingCase(variant.Name, "decryption", 128, plaintext.Length,
                    iterations => TransformBlocks(decrypt, ciphertext, restored, blockSize, iterations)));
            }
        }

        return cases.ToArray();
    }

    private static int WarmUp(Action<int> execute)
    {
        int iterations = 1;
        double warmedSeconds = 0;
        while (true)
        {
            double elapsed = Measure(execute, iterations);
            warmedSeconds += elapsed;
            if (elapsed < TargetSampleSeconds)
            {
                iterations = checked(iterations * 2);
            }
            else if (warmedSeconds >= MinimumWarmUpSeconds)
            {
                return iterations;
            }
        }
    }

    private static double Measure(Action<int> execute, int iterations)
    {
        long start = Stopwatch.GetTimestamp();
        execute(iterations);
        long elapsed = Stopwatch.GetTimestamp() - start;
        return (double)elapsed / Stopwatch.Frequency;
    }

    private static void ExpandKeys(Func<byte[], Array> expand, byte[] key, int iterations)
    {
        Array? lastSchedule = null;
        for (int iteration = 0; iteration < iterations; iteration++)
        {
            lastSchedule = expand(key);
        }

        GC.KeepAlive(lastSchedule);
    }

    private static void TransformBlocks(BlockTransform transform, byte[] input, byte[] output, int blockSize, int iterations)
    {
        for (int iteration = 0; iteration < iterations; iteration++)
        {
            for (int offset = 0; offset < input.Length; offset += blockSize)
            {
                transform(input.AsSpan(offset, blockSize), output.AsSpan(offset, blockSize));
            }
        }
    }

    private delegate void BlockTransform(ReadOnlySpan<byte> input, Span<byte> output);

    private sealed record TimingCase(string Algorithm, string Operation, int KeyBits, int DataBytes, Action<int> Execute);
}

internal sealed record TimingResult(
    string Algorithm, string Operation, int KeyBits, int DataBytes, int IterationsPerSample, double[] ElapsedSeconds);
