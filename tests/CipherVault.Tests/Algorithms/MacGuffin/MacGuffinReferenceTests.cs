using System.Buffers.Binary;
using System.Security.Cryptography;
using CipherVault.Cryptography.Abstractions;
using CipherVault.Cryptography.Algorithms.MacGuffin;

namespace CipherVault.Tests.Algorithms.MacGuffin;

[Trait("Reference", "https://www.schneier.com/wp-content/uploads/2016/02/paper-macguffin.pdf#page=8")]
public sealed class MacGuffinReferenceTests
{
    public static TheoryData<string, string, string> AuthorCVectors => new()
    {
        { "00000000000000000000000000000000", "0000000000000000", "A560AE037FDC2DB4" },
        { "00000000000000000000000000000000", "0123456789ABCDEF", "FD8781E977BB6407" },
        { "00112233445566778899AABBCCDDEEFF", "0000000000000000", "024DAC786E112E95" },
        { "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFF", "438718F43A614B82" },
        { "000102030405060708090A0B0C0D0E0F", "0001020304050607", "DDD524724DAB18E8" },
        { "A3F1095C7E21B4D6089AEC35724F1B60", "D5A70C2E9138F64B", "52FC193D9BDE3D1E" },
        { "1032547698BADCFEEFCDAB8967452301", "8040201008040201", "C05636EB6DBA2D77" },
        { "DEADBEEFCAFEBABE0123456789ABCDEF", "FFEEDDCCBBAA9988", "7192F627B1FB9798" }
    };

    public static TheoryData<string, string> AuthorCScheduleHashes => new()
    {
        { "00000000000000000000000000000000", "D4730F491AF5C29CC484223D8C6E13BE869EBD71B6C3CB1072C338905445DD92" },
        { "00112233445566778899AABBCCDDEEFF", "767B4458E99E6553537F63E529D08C9438AF64AEC569988920A48D57FC50CFEC" },
        { "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", "A96B899AF1B5791CE36987C0B74A4E94F59FC713430305DDBA48ED3727B3D93A" },
        { "000102030405060708090A0B0C0D0E0F", "ABFCF3F716268BC23D474EB73877FA6B9418F466396E8FAE2686A302D3805A50" },
        { "A3F1095C7E21B4D6089AEC35724F1B60", "7D0668E2176BFDB1F30190D182AAAD14DB2267CA3B6680D8304280900508D07B" },
        { "1032547698BADCFEEFCDAB8967452301", "DA9FE4807251A2298737499AC011E952AFD24A69FEE58B29EDC9A0BD38D2C4F0" },
        { "DEADBEEFCAFEBABE0123456789ABCDEF", "E5908D60B098040FCA7433B33414447AA54261ACBA40BA781FB51061AA820459" }
    };

    [Theory]
    [MemberData(nameof(AuthorCVectors))]
    public void EncryptBlock_MatchesAuthorC(string keyHex, string plaintextHex, string ciphertextHex)
    {
        ISymmetricCipher cipher = new MacGuffinCipher(Convert.FromHexString(keyHex));
        byte[] ciphertext = new byte[8];

        cipher.EncryptBlock(Convert.FromHexString(plaintextHex), ciphertext);

        Assert.Equal(Convert.FromHexString(ciphertextHex), ciphertext);
    }

    [Theory]
    [MemberData(nameof(AuthorCVectors))]
    public void DecryptBlock_MatchesAuthorC(string keyHex, string plaintextHex, string ciphertextHex)
    {
        ISymmetricCipher cipher = new MacGuffinCipher(Convert.FromHexString(keyHex));
        byte[] plaintext = new byte[8];

        cipher.DecryptBlock(Convert.FromHexString(ciphertextHex), plaintext);

        Assert.Equal(Convert.FromHexString(plaintextHex), plaintext);
    }

    [Theory]
    [MemberData(nameof(AuthorCScheduleHashes))]
    public void ExpandKey_MatchesTheEntireAuthorCSchedule(string keyHex, string expectedHash)
    {
        ushort[] roundKeys = MacGuffinKeyExpansion.ExpandKey(Convert.FromHexString(keyHex));
        Assert.Equal(96, roundKeys.Length);

        byte[] littleEndianSchedule = new byte[96 * sizeof(ushort)];
        for (int word = 0; word < roundKeys.Length; word++)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(littleEndianSchedule.AsSpan(word * sizeof(ushort)), roundKeys[word]);
        }

        Assert.Equal(expectedHash, Convert.ToHexString(SHA256.HashData(littleEndianSchedule)));
    }
}
