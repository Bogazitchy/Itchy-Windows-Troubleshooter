using ItchyWindowsTroubleshooter.Models;
using ItchyWindowsTroubleshooter.Services;
using Xunit;

namespace ItchyWindowsTroubleshooter.Tests;

public sealed class EventDiagnosisTests
{
    private static EventRecordItem Event(string provider, int id, string log = "System") =>
        new(null, log, provider, id, "Error", "Test");

    [Theory]
    [InlineData("Microsoft-Windows-Kernel-Power", 86, "Dogrudan Ariza")]
    [InlineData("Microsoft-Windows-MemoryDiagnostics-Results", 1202, "Dogrudan Ariza")]
    [InlineData("Microsoft-Windows-Kernel-Boot", 29, "Yapilandirma")]
    [InlineData("EventLog", 6008, "Sonuc Olayi")]
    [InlineData("volsnap", 25, "Izleme Bulgusu")]
    [InlineData("volsnap", 36, "Yapilandirma")]
    [InlineData("Microsoft-Windows-DNS-Client", 1014, "Izleme Bulgusu")]
    [InlineData("Tcpip", 4227, "Izleme Bulgusu")]
    [InlineData("Tcpip", 4231, "Izleme Bulgusu")]
    [InlineData("Microsoft-Windows-NDIS", 10400, "Izleme Bulgusu")]
    public void RequiresExactSourceAndChannel(string provider, int id, string role)
    {
        var finding = Assert.Single(EventDiagnosisService.Analyze([Event(provider, id)]));
        Assert.Equal(role, finding.Role);
        Assert.Contains(provider, finding.Evidence);
        Assert.Empty(EventDiagnosisService.Analyze([
            Event(provider + "-Other", id), Event(provider, id, "Application")]));
    }

    [Fact]
    public void DoesNotReclassifySuccessOrExistingCrashSignals()
    {
        Assert.Empty(EventDiagnosisService.Analyze([
            Event("Microsoft-Windows-MemoryDiagnostics-Results", 1201),
            Event("Microsoft-Windows-MemoryDiagnostics-Results", 1101),
            Event("Microsoft-Windows-Kernel-Power", 41),
            Event("Microsoft-Windows-WER-SystemErrorReporting", 1001),
            Event("Microsoft-Windows-WHEA-Logger", 18),
            Event("Microsoft-Windows-User Profiles Service", 1511)]));
        var profile = Assert.Single(EventDiagnosisService.Analyze([
            Event("Microsoft-Windows-User Profiles Service", 1511, "Application")]));
        Assert.False(profile.IsRootCauseCandidate);
    }

    [Fact]
    public void RepeatsAreNotIndependentSources()
    {
        var item = Event("microsoft-windows-resource-exhaustion-detector", 2004);
        var time = new DateTime(2026, 1, 2);
        var finding = Assert.Single(EventDiagnosisService.Analyze([
            item, item with { TimeCreated = time, Message = "example.exe" },
            item with { TimeCreated = time.AddDays(-1) }]));
        Assert.Equal(3, finding.OccurrenceCount);
        Assert.Equal(1, finding.IndependentSourceCount);
        Assert.Equal(time, finding.LatestOccurrence);
        Assert.Contains("example.exe", finding.Evidence);
    }
}
