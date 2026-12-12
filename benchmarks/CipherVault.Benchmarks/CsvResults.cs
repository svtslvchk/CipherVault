namespace CipherVault.Benchmarks;

internal static class CsvResults
{
    private const double NanosecondsPerSecond = 1_000_000_000d;
    private const double BytesPerMiB = 1024d * 1024;

    internal static void Write(string directory, TimingResult[] timings, AvalancheResult[] avalanche)
    {
        WriteTimings(directory, timings);
        WriteAvalanche(directory, avalanche);
    }

    private static void WriteTimings(string directory, TimingResult[] results)
    {
        using var samples = File.CreateText(Path.Combine(directory, "timing-samples.csv"));
        using var summary = File.CreateText(Path.Combine(directory, "timing-summary.csv"));
        samples.WriteLine("algorithm,operation,key_bits,data_bytes,sample,iterations,elapsed_seconds,nanoseconds_per_operation,mib_per_second");
        summary.WriteLine("algorithm,operation,key_bits,data_bytes,samples,iterations_per_sample,mean_nanoseconds,median_nanoseconds,sample_sd_nanoseconds,mib_per_second");
        foreach (TimingResult result in results)
        {
            double[] times = result.ElapsedSeconds.Select(seconds => seconds / result.IterationsPerSample).ToArray();
            for (int index = 0; index < times.Length; index++)
            {
                string throughput = Throughput(result.DataBytes, times[index]);
                samples.WriteLine(FormattableString.Invariant(
                    $"{result.Algorithm},{result.Operation},{result.KeyBits},{result.DataBytes},{index + 1},{result.IterationsPerSample},{result.ElapsedSeconds[index]:R},{times[index] * NanosecondsPerSecond:R},{throughput}"));
            }

            var statistics = new SampleStatistics(times.Select(time => time * NanosecondsPerSecond).ToArray());
            string meanThroughput = Throughput(result.DataBytes, statistics.Mean / NanosecondsPerSecond);
            summary.WriteLine(FormattableString.Invariant(
                $"{result.Algorithm},{result.Operation},{result.KeyBits},{result.DataBytes},{times.Length},{result.IterationsPerSample},{statistics.Mean:R},{statistics.Median:R},{statistics.StandardDeviation:R},{meanThroughput}"));
        }
    }

    private static string Throughput(int bytes, double seconds) =>
        bytes == 0 ? "" : FormattableString.Invariant($"{bytes / BytesPerMiB / seconds:R}");

    private static void WriteAvalanche(string directory, AvalancheResult[] results)
    {
        using var samples = File.CreateText(Path.Combine(directory, "avalanche-samples.csv"));
        using var summary = File.CreateText(Path.Combine(directory, "avalanche-summary.csv"));
        samples.WriteLine("algorithm,changed_input,block_bits,key_bits,sample,flipped_bit,changed_bits,changed_percent");
        summary.WriteLine("algorithm,changed_input,block_bits,key_bits,samples,mean_bits,min_bits,max_bits,sample_sd_bits,mean_percent,min_percent,max_percent,sample_sd_percentage_points");
        foreach (AvalancheResult result in results)
        {
            double percentPerBit = 100d / result.BlockBits;
            for (int index = 0; index < result.Samples.Length; index++)
            {
                AvalancheSample sample = result.Samples[index];
                samples.WriteLine(FormattableString.Invariant(
                    $"{result.Algorithm},{result.ChangedInput},{result.BlockBits},{result.KeyBits},{index + 1},{sample.FlippedBit},{sample.ChangedBits},{sample.ChangedBits * percentPerBit:R}"));
            }

            var statistics = new SampleStatistics(result.Samples.Select(sample => (double)sample.ChangedBits).ToArray());
            summary.WriteLine(FormattableString.Invariant(
                $"{result.Algorithm},{result.ChangedInput},{result.BlockBits},{result.KeyBits},{result.Samples.Length},{statistics.Mean:R},{statistics.Min:R},{statistics.Max:R},{statistics.StandardDeviation:R},{statistics.Mean * percentPerBit:R},{statistics.Min * percentPerBit:R},{statistics.Max * percentPerBit:R},{statistics.StandardDeviation * percentPerBit:R}"));
        }
    }

    private readonly struct SampleStatistics
    {
        internal SampleStatistics(double[] values)
        {
            Array.Sort(values);
            int middle = values.Length / 2;
            Mean = values.Average();
            Median = values.Length % 2 == 0 ? (values[middle - 1] + values[middle]) / 2 : values[middle];
            Min = values[0];
            Max = values[^1];

            double sumSquaredDeviations = 0;
            foreach (double value in values)
            {
                double deviation = value - Mean;
                sumSquaredDeviations += deviation * deviation;
            }

            StandardDeviation = Math.Sqrt(sumSquaredDeviations / (values.Length - 1));
        }

        internal double Mean { get; }
        internal double Median { get; }
        internal double Min { get; }
        internal double Max { get; }
        internal double StandardDeviation { get; }
    }
}
