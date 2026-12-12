using System.Runtime.InteropServices;
using CipherVault.Benchmarks;
using CipherVault.Cryptography.Abstractions;
using CipherVault.Cryptography.Algorithms.MacGuffin;
using CipherVault.Cryptography.Algorithms.Rc6;

#if DEBUG
Console.Error.WriteLine("Run the benchmarks with -c Release.");
return 2;
#else
if (args.Length > 1)
{
    Console.Error.WriteLine("Usage: CipherVault.Benchmarks [output-directory]");
    return 2;
}

string outputDirectory = args.Length == 1
    ? Path.GetFullPath(args[0])
    : Path.Combine(AppContext.BaseDirectory, "benchmark-results");
Directory.CreateDirectory(outputDirectory);

CipherVariant[] variants =
[
    new("RC6", [16, 24, 32], key => new Rc6Cipher(key), key => Rc6KeySchedule.ExpandKey(key)),
    new("MacGuffin", [16], key => new MacGuffinCipher(key), key => MacGuffinKeyExpansion.ExpandKey(key))
];

Console.WriteLine($"{RuntimeInformation.FrameworkDescription}, {RuntimeInformation.OSDescription}, {RuntimeInformation.ProcessArchitecture}");
Console.WriteLine("Warming up and measuring key schedules and block operations.");
TimingResult[] timings = TimingExperiments.Run(variants);
Console.WriteLine("Measuring plaintext and key avalanche.");
AvalancheResult[] avalanche = AvalancheExperiments.Run(variants);
CsvResults.Write(outputDirectory, timings, avalanche);
Console.WriteLine($"Results saved in {outputDirectory}");
return 0;
#endif

namespace CipherVault.Benchmarks
{
    internal sealed record CipherVariant(
        string Name, int[] KeySizesInBytes, Func<byte[], ISymmetricCipher> CreateCipher, Func<byte[], Array> ExpandKey);
}
