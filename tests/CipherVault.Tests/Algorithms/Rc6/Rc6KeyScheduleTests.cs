using System.Buffers.Binary;
using System.Security.Cryptography;
using CipherVault.Cryptography.Algorithms.Rc6;

namespace CipherVault.Tests.Algorithms.Rc6;

public sealed class Rc6KeyScheduleTests
{
    internal const string BouncyCastleReference = "https://www.nuget.org/packages/BouncyCastle.Cryptography/2.5.1";
    private const string KeyMaterial = "00112233445566778899AABBCCDDEEFF102132435465768798A9BACBDCEDFE0F";

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void ExpandKey_Returns44DeterministicSubkeysWithoutChangingTheKey(int keyLength)
    {
        byte[] key = Convert.FromHexString(KeyMaterial);
        ReadOnlySpan<byte> keySlice = key.AsSpan(0, keyLength);
        byte[] original = (byte[])key.Clone();

        uint[] first = Rc6KeySchedule.ExpandKey(keySlice);
        Assert.Equal(original, key);
        uint[] second = Rc6KeySchedule.ExpandKey(keySlice);
        Assert.Equal(original, key);

        Assert.Equal(44, first.Length);
        Assert.Equal(first, second);
        Assert.NotSame(first, second);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(20)]
    public void KeyScheduleAndCipher_RejectUnsupportedKeyLengths(int keyLength)
    {
        byte[] key = new byte[keyLength];

        Assert.Throws<ArgumentException>("key", () => Rc6KeySchedule.ExpandKey(key));
        Assert.Throws<ArgumentException>("key", () => new Rc6Cipher(key));
    }

    [Theory]
    [Trait("Reference", BouncyCastleReference)]
    [InlineData(16, "B8FDC84683BE860EACB6E28112BBA994C5925463997C52BF2E658BC1FC6CDCD0")]
    [InlineData(24, "3A2EF136A3D91F000ABD4607C94BEAFB71B3B3C11BE6F2E08110F23AF128761F")]
    [InlineData(32, "2F54A9C39049121B8DB68368D8FF5478E8181CBB4AD5C5A11B88DBB482CE4FDA")]
    public void ExpandKey_MatchesIndependentLittleEndianScheduleDigest(int keyLength, string expectedDigestHex)
    {
        byte[] key = Convert.FromHexString(KeyMaterial);
        uint[] subkeys = Rc6KeySchedule.ExpandKey(key.AsSpan(0, keyLength));

        Assert.Equal(44, subkeys.Length);
        Span<byte> littleEndianWords = stackalloc byte[44 * sizeof(uint)];
        for (int index = 0; index < subkeys.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(littleEndianWords.Slice(index * sizeof(uint), sizeof(uint)), subkeys[index]);
        }

        Assert.Equal(Convert.FromHexString(expectedDigestHex), SHA256.HashData(littleEndianWords));
    }
}
