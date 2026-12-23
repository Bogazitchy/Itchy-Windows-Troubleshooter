using System.Text.Json;
using ItchyWindowsTroubleshooter.Models;

namespace ItchyWindowsTroubleshooter.Services;

public static class RepairOutcomeParser
{
    public static RepairOutcome ParseDismHealth(CommandResult result)
        => ParseHealth(result, false);

    public static RepairOutcome ParseSfcVerification(CommandResult result)
        => ParseHealth(result, true);

    private static RepairOutcome ParseHealth(CommandResult result, bool sfc)
    {
        if (result.ExitCode == 3010) return RepairOutcome.RestartRequired;
        var lines = result.Output.Replace("\0", "").Replace("\uFEFF", "")
            .Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        bool Has(string text) => lines.Any(line => line.Contains(text, StringComparison.OrdinalIgnoreCase));
        bool Exact(string text) => lines.Contains(text, StringComparer.OrdinalIgnoreCase);

        if (sfc && (Has("system repair pending") || Has("pending system repair") ||
                    Has("bekleyen bir sistem onarımı"))) return RepairOutcome.RestartRequired;
        if (!result.Success || result.ExitCode != 0 || Has("Error:") || Has("Hata:") ||
            Has("could not perform") || Has("gerçekleştiremedi") ||
            Has("found integrity violations") || Has("found corrupt files") ||
            Has("bütünlük ihlalleri buldu") || Has("bozuk dosyalar buldu") ||
            Has("component store is repairable") || Has("component store cannot be repaired") ||
            Has("bileşen deposu onarılabilir") || Has("bileşen deposu onarılamaz"))
            return RepairOutcome.Failed;

        bool clean = sfc
            ? Exact("Windows Resource Protection did not find any integrity violations.") ||
              Exact("Windows Kaynak Koruması herhangi bir bütünlük ihlali bulamadı.") ||
              Exact("Windows Kaynak Koruması bütünlük ihlali bulamadı.")
            : Exact("No component store corruption detected.") ||
              Exact("Bileşen deposunda bozulma algılanmadı.");
        return clean ? RepairOutcome.Succeeded : RepairOutcome.Unverified;
    }

    public static RepairOutcome Parse(CommandResult result) => Parse(result, []);

    public static RepairOutcome Parse(CommandResult result, string[] requiredSteps)
    {
        var lines = result.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (lines.Count(x => x.StartsWith('{') && x.Contains("ItchyRepair")) > 1)
            return RepairOutcome.Failed;
        if (lines.LastOrDefault() is { } line && line.StartsWith('{'))
        {
            try
            {
                using var document = JsonDocument.Parse(line);
                var root = document.RootElement;
                if (root.GetProperty("ItchyRepair").ValueKind != JsonValueKind.True) return RepairOutcome.Failed;
                var status = root.GetProperty("Status").GetString();
                var steps = root.GetProperty("Steps").EnumerateArray().ToList();
                var failures = steps.Any(x => !x.GetProperty("Success").GetBoolean());
                if (status == "Partial" && failures && result.ExitCode == 2) return RepairOutcome.PartiallySucceeded;
                if (!result.Success || result.ExitCode != 0 || failures || steps.Count == 0) return RepairOutcome.Failed;
                if (requiredSteps.Any(name => steps.Count(step => step.GetProperty("Name").GetString() == name) != 1))
                    return RepairOutcome.Unverified;
                return status switch
                {
                    "Succeeded" => RepairOutcome.Succeeded,
                    "RestartRequired" => RepairOutcome.RestartRequired,
                    _ => RepairOutcome.Failed
                };
            }
            catch (Exception ex) when (ex is JsonException or InvalidOperationException or KeyNotFoundException) { }
        }
        if (result.ExitCode == 3010) return RepairOutcome.RestartRequired;
        return result.Success && result.ExitCode == 0 ? RepairOutcome.Unverified : RepairOutcome.Failed;
    }
}
