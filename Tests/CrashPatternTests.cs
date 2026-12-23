using ItchyWindowsTroubleshooter.Models;
using ItchyWindowsTroubleshooter.Services;
using Xunit;

namespace ItchyWindowsTroubleshooter.Tests;

public sealed class CrashPatternTests
{
    private static DumpAnalysisItem Crash(string file, string driver) =>
        new(file, file, null, "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "")
        {
            FailureIdHash = "{same}",
            ImportantThirdPartyDrivers = [new(driver, driver, "Network", 1, true, false, false, false, true, "")]
        };

    [Fact]
    public void RepeatedSignatureDoesNotOverrideCompetingSites()
    {
        var result = new DumpCorrelationService().Analyze(
            [Crash("a", "Netwtw10.sys"), Crash("b", "rt640x64.sys")], []);
        Assert.Contains("{same}", result.CommonPattern);
        Assert.Contains("rt640x64.sys", result.Diagnosis);
        Assert.Contains("Netwtw10.sys", result.Diagnosis);
        Assert.True(Assert.Single(result.Candidates).EvidenceScore < 65);
    }

    [Fact]
    public void DirectNetworkFaultNamesVerificationTarget()
    {
        var result = new DumpCorrelationService().Analyze([Crash("a", "Netwtw10.sys")], []);
        Assert.Equal(RootCauseCategory.NetworkDriver, Assert.Single(result.Candidates).Category);
        Assert.Contains("Netwtw10.sys", result.TroubleshootingSteps[0]);
    }

    [Theory]
    [InlineData("WdFilter.sys")]
    [InlineData("dxgmms2.sys")]
    [InlineData("NETIO.sys")]
    public void WindowsComponentsAreNotThirdParty(string module)
    {
        var parsed = new WinDbgOutputParser().Parse($"IMAGE_NAME: {module}");
        Assert.Empty(new DriverClassificationService().BuildEvidence(parsed));
    }
}
