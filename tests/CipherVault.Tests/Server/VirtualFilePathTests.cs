using CipherVault.Server.Services;

namespace CipherVault.Tests.Server;

public sealed class VirtualFilePathTests
{
    [Fact]
    public void NormalizePreservesCanonicalPathsAndNormalizesUnicode()
    {
        Assert.Equal("/documents/report.pdf", VirtualFilePath.Normalize("/documents/report.pdf"));
        Assert.Equal("/caf\u00E9/report.pdf", VirtualFilePath.Normalize("/cafe\u0301/report.pdf"));
    }

    [Theory]
    [InlineData("documents/report.pdf")]
    [InlineData("/")]
    [InlineData("//server/share/file")]
    [InlineData("/documents/")]
    [InlineData("/documents/../file")]
    [InlineData("/./file")]
    [InlineData("/documents\\file")]
    [InlineData("/documents/invalid\nname")]
    [InlineData("/C:/file")]
    public void NormalizeRejectsUnsafeOrAmbiguousPaths(string path)
    {
        Assert.Throws<ArgumentException>(() => VirtualFilePath.Normalize(path));
    }
}
