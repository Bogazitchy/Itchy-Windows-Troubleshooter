using ItchyWindowsTroubleshooter.Services;
using Xunit;

namespace ItchyWindowsTroubleshooter.Tests;

public sealed class DeepHealthTests
{
    [Fact]
    public async Task TimeoutPreservesCompletedRowsAndMarksMissingSources()
    {
        const string output = """
            {"Category":"Dosya sistemi","Component":"NTFS DirtyBit C:","Status":"Uyari","Value":"Denetim gerekli","Detail":"Yedek alın."}
            {"Category":"Windows hizmetleri","Component":"BITS","Status":"Normal"}
            {"Category":"CBS"
            """;
        var runner = new EvidenceSafetyTests.FakeRunner(new("", -1, output, false));
        var result = await new SystemHealthAnalysisService(runner, _ => Task.CompletedTask).ScanAsync(default);
        Assert.Contains(result.Checks, x => x.Component == "NTFS DirtyBit C:" && x.Status == "Uyari");
        Assert.Contains(result.Coverage, x => x.Source == "Windows hizmetleri" && x.Status == "Kismi" && x.RecordCount == 1);
        Assert.Contains(result.Coverage, x => x.Source == "CBS" && x.Status == "Erisilemedi" && x.RecordCount == 0);
        Assert.Contains(result.Checks, x => x.Category == "CBS" && x.Status == "Okunamadi");
        Assert.Contains("/Online /Cleanup-Image /CheckHealth /English", runner.Scripts);
    }
}
