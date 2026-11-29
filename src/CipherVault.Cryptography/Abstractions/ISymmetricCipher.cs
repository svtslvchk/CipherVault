namespace CipherVault.Cryptography.Abstractions;

public interface ISymmetricCipher
{
    int BlockSizeInBytes { get; }

    int KeySizeInBytes { get; }

    void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output);

    void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output);
}
