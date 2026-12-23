using ItchyWindowsTroubleshooter.Services;
using Xunit;

namespace ItchyWindowsTroubleshooter.Tests;

public sealed class DeepDumpTests
{
    [Fact]
    public void CompactPageFaultUsesThirdArgument()
    {
        var parsed = new WinDbgOutputParser().Parse("""
            BugCheck 50, {0, 2, fffff801`00001000, 2}
            fffff801`00001000 fffff801`00002000 sample sample.sys
            """);
        Assert.Equal("Write", parsed.AccessType);
        Assert.Equal("0xFFFFF80100001000", parsed.FaultingAddress);
        Assert.Equal("sample", parsed.FaultingModule);
    }

    [Theory]
    [InlineData("00001000 00002000 old")]
    [InlineData("Unloaded modules:\n00001000 00003000 old")]
    [InlineData("00001000 00003000 one\n00002000 00004000 two")]
    [InlineData("ExceptionAddress: 00002001\n00001000 00003000 old")]
    public void AmbiguousOrExcludedRangeDoesNotAssignDriver(string ranges)
    {
        var parsed = new WinDbgOutputParser().Parse("Bugcheck code 000000d1\nArguments 0 2 1 2000\n" + ranges);
        Assert.Equal("Write", parsed.AccessType);
        Assert.Empty(parsed.FaultingModule);
    }

    [Fact]
    public void KmodeAccessViolationUsesExceptionInformation()
    {
        var parsed = new WinDbgOutputParser().Parse("BugCheck 1E, {ffffffffc0000005, 12345678, 8, 20}");
        Assert.Equal("Execute", parsed.AccessType);
        Assert.Equal("0x00000020", parsed.AttemptedAddress);
    }
}
