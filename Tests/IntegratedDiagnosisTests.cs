using ItchyWindowsTroubleshooter.Models;
using ItchyWindowsTroubleshooter.Services;
using Xunit;

namespace ItchyWindowsTroubleshooter.Tests;

public sealed class IntegratedDiagnosisTests
{
    [Fact]
    public void StopCodeSurvivesMissingDumpAndIgnoresApplicationWer()
    {
        var crash = new EventRecordItem(DateTime.Now, "System", "Microsoft-Windows-WER-SystemErrorReporting", 1001, "Error", "Bugcheck: 0x0000003b (0xc0000005, 0x0)");
        var other = crash with { LogName = "Application", Provider = "Windows Error Reporting" };
        var results = SystemAnalysisService.BuildFindings([crash, other], [], [], [], [], []);
        var item = Assert.Single(results, x => x.Component == "0x3B");
        Assert.Equal(1, item.OccurrenceCount);
        Assert.False(item.IsRootCauseCandidate);
        Assert.Contains("SYSTEM_SERVICE_EXCEPTION", item.Title);
        Assert.Equal("bsod", item.ActionId);
    }

    [Fact]
    public void BrokenFileDoesNotProveCrash()
    {
        DumpAnalysisItem dump = new("bad.dmp", "", null, "", "Bozuk", "Okunamadı", "", "", "", "", "", "", "", "", "", "", "", "", "", "");
        var item = Assert.Single(SystemAnalysisService.BuildFindings([], [], [], [dump], [], []));
        Assert.False(item.IsRootCauseCandidate);
        Assert.Equal(Severity.Warning, item.Severity);
    }

    [Fact]
    public void MissingDriversRemainIndividuallyActionable()
    {
        var devices = Enumerable.Range(1, 8).Select(n => $"Device {n} - Aygit hata kodu: 28").ToList();
        var items = SystemAnalysisService.BuildFindings([], [], [], [], devices, []);
        Assert.Equal(8, items.Count);
        Assert.All(items, x => { Assert.Equal("devices", x.ActionId); Assert.Contains("kurulu değil", x.Cause); });
    }

    [Theory]
    [InlineData(false, "No component store corruption detected.", "Normal", "")]
    [InlineData(false, "The component store is repairable.", "Uyari", "dism-restore")]
    [InlineData(false, "The component store cannot be repaired.", "Kritik", "")]
    [InlineData(false, "Operation completed", "Yorumlanamadi", "")]
    [InlineData(true, "Windows Resource Protection found integrity violations.", "Uyari", "sfc")]
    [InlineData(true, "Windows Resource Protection did not find any integrity violations.", "Normal", "")]
    public void IntegrityCheckRequiresExplicitEvidence(bool sfc, string output, string status, string action)
    {
        var check = ExtendedWindowsChecks.Interpret(new("", 0, output, true), sfc);
        Assert.Equal(status, check.Status);
        Assert.Equal(action, WindowsEvidence.HealthAction(check));
    }

    [Fact]
    public void ReportsIncludeActionsAndEncodedVerification()
    {
        Finding finding = new(Severity.Warning, "SFC", "", "", "") { ActionId = "sfc" };
        RepairResult result = new("SFC", false, 1, "<bad>", DateTime.Now, DateTime.Now) { Outcome = RepairOutcome.Failed };
        ReportSnapshot s = new("", "", "", "", "", [finding], [], [], [], [], [], [], [], [], [], [], [], [result], "", "");
        var html = ReportService.BuildHtml(s);
        Assert.Contains("&lt;bad&gt;", html);
        Assert.DoesNotContain("<bad>", html);
        Assert.Contains(finding.ActionLabel, System.Net.WebUtility.HtmlDecode(html));
        Assert.Contains(finding.ActionLabel, ReportService.BuildText(s));
        Assert.Contains(result.Output, ReportService.BuildText(s));
    }
}
