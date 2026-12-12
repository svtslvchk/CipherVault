using CipherVault.Client;

namespace CipherVault.Tests.Client;

public sealed class ConsoleLocalPathTests
{
    [Theory]
    [InlineData(@"\\wsl.localhost\Ubuntu\home\user\files", "/home/user/files")]
    [InlineData(@"\\\wsl.localhost\ubuntu\home\user\files\", "/home/user/files/")]
    [InlineData("\"\\\\wsl$\\Ubuntu\\home\\user\\a b\"", "/home/user/a b")]
    [InlineData(@"\\wsl.localhost\Debian\home\user\files", null)]
    [InlineData(@"\\other-computer\share\files", null)]
    [InlineData(@"C:\Users\user\files", null)]
    [InlineData("\"/home/user/a b\"", "/home/user/a b")]
    public void NormalizesPathsForCurrentWslDistribution(string input, string? expected) =>
        Assert.Equal(expected, ConsoleText.NormalizeLocalPath(input, windows: false, wslDistribution: "Ubuntu"));

    [Fact]
    public void LeavesNativeWindowsPathToWindows() =>
        Assert.Equal(@"\\wsl.localhost\Ubuntu\home\user", ConsoleText.NormalizeLocalPath(
            @"\\wsl.localhost\Ubuntu\home\user", windows: true, wslDistribution: null));
}
