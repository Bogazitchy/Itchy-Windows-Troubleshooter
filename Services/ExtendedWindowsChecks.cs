using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using ItchyWindowsTroubleshooter.Models;

namespace ItchyWindowsTroubleshooter.Services;

internal static class WindowsEvidence
{
    public static string StopCode(string message)
    {
        // A bugcheck tuple starts with the stop code, never one of its parameters.
        var code = Regex.Match(message, @"(?i)\b0x[0-9a-f]{1,8}(?=\s*\(\s*0x)").Value;
        return BugCheckKnowledgeBase.NormalizeCode(code);
    }

    public static string DeviceIssue(string device) => device.Split(':').Last().Trim() switch
    {
        "10" => "Aygıt başlatılamadı. Üretici sürücüsü ve aygıtın güç bağlantısını kontrol edin.",
        "12" => "Aygıt için yeterli kaynak ayrılamadı. Aygıt Yöneticisi’ndeki kaynak çakışmalarını kontrol edin.",
        "19" => "Aygıtın yapılandırması eksik veya hasarlı. Son sürücü değişikliğini inceleyin.",
        "28" => "Aygıtın sürücüsü kurulu değil. Donanım kimliğine uygun üretici paketini yükleyin.",
        "31" or "39" => "Windows aygıt sürücüsünü yükleyemedi. Sürücü ayrıntılarını ve Code Integrity kayıtlarını inceleyin.",
        "43" => "Aygıt sorun bildirdiği için Windows aygıtı durdurdu. Sürücüyü ve donanımı ayrı test edin.",
        "52" => "Sürücü imzası doğrulanamadı. Üreticinin imzalı sürümünü kullanın.",
        _ => "Windows aygıt yöneticisi hata kodu bildirdi."
    };

    public static string HealthAction(HealthCheckItem item) => item switch
    {
        { Component: "SFC /verifyonly", Value: "Bütünlük ihlali" } => "sfc",
        { Component: "DISM /ScanHealth", Value: "Onarılabilir bozulma" } => "dism-restore",
        { Component: "CBS.log" or "Bilesen deposu" } => "dism-scan",
        { Component: "WindowsUpdateClient" } => "update",
        { Component: "Windows Bellek Tanilama" } => "memory",
        { Component: "Windows dump yapilandirmasi" or "Pagefile" } => "crash-settings",
        { Category: "Windows hizmetleri" } => "services",
        { Category: "Ağ" } => "network",
        { Component: var name } when Regex.IsMatch(name, "^NTFS DirtyBit [A-Za-z]:$") => "chkdsk-scan",
        _ => ""
    };
}

internal sealed class ExtendedWindowsChecks(ICommandRunner runner, Func<string, Task> log)
{
    public async Task<SystemHealthScanResult> ScanAsync(bool verifyFiles, CancellationToken token)
    {
        var rows = await Task.Run(NetworkChecks, token);
        if (verifyFiles)
        {
            foreach (var sfc in new[] { false, true })
            {
                token.ThrowIfCancellationRequested();
                var label = sfc ? "SFC /verifyonly" : "DISM /ScanHealth";
                await log($"Bütünlük denetimi {(sfc ? 2 : 1)}/2 • {label}");
                try
                {
                    var timeout = TimeSpan.FromMinutes(60);
                    var result = sfc
                        ? await runner.RunPowerShellAsync(RepairScripts.SfcVerify, token, false, label, timeout)
                        : await runner.RunExecutableAsync(System.IO.Path.Combine(Environment.SystemDirectory, "dism.exe"),
                            "/English /Online /Cleanup-Image /ScanHealth", label, token, timeout);
                    rows.Add(Interpret(result, sfc));
                }
                catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or System.IO.IOException)
                {
                    rows.Add(new(DateTime.Now, "Bütünlük", label, "Okunamadi", "Başlatılamadı", ex.Message));
                }
            }
        }
        var coverage = rows.GroupBy(x => x.Category == "Ağ" ? "Ağ yapılandırması" : x.Component)
            .Select(g => new ScanCoverageItem(g.Key, g.All(x => x.Availability == DataAvailability.Read) ? "Tamamlandi" :
                g.Any(x => x.Availability == DataAvailability.Read) ? "Kismi" : "Erisilemedi",
                g.Count(x => x.Availability == DataAvailability.Read), string.Join(" • ", g.Select(x => x.Value)))).ToList();
        return new(rows, coverage);
    }

    internal static HealthCheckItem Interpret(CommandResult result, bool sfc)
    {
        var label = sfc ? "SFC /verifyonly" : "DISM /ScanHealth";
        var outcome = sfc ? RepairOutcomeParser.ParseSfcVerification(result) : RepairOutcomeParser.ParseDismHealth(result);
        var output = result.Output.Replace("\0", "").Trim();
        var tail = output.Length <= 500 ? output : output[^500..];
        HealthCheckItem Row(string state, string value, string next) =>
            new(DateTime.Now, "Bütünlük", label, state, value, $"{next} (Çıkış {result.ExitCode})\n{tail}");
        if (outcome == RepairOutcome.RestartRequired)
            return Row("Uyari", "Yeniden başlatma bekleniyor", "Çalışmanızı kaydedip yeniden başlatın ve kontrolü tekrarlayın.");
        if (outcome == RepairOutcome.Succeeded)
            return Row("Normal", "Bozulma saptanmadı", "Kontrol tamamlandı.");
        if (result.ExitCode is -1 or 740 or 5)
            return Row("Okunamadi", result.ExitCode == -1 ? "Süre aşıldı" : "Erişim engellendi", "Yönetici izniyle tekrar deneyin.");
        bool Has(string term) => output.Contains(term, StringComparison.OrdinalIgnoreCase);
        if (sfc && (Has("found integrity violations") || Has("bütünlük ihlalleri buldu") || Has("bozuk dosyalar buldu")))
            return Row("Uyari", "Bütünlük ihlali", "Önce bileşen deposunu kontrol edin. Ardından SFC onarımını çalıştırın.");
        if (!sfc && result.Success && Has("component store cannot be repaired"))
            return Row("Kritik", "Bileşen deposu onarılamıyor", "Verileri yedekleyin ve eşleşen Windows medyasıyla yerinde onarımı değerlendirin.");
        if (!sfc && result.Success && Has("component store is repairable"))
            return Row("Uyari", "Onarılabilir bozulma", "DISM RestoreHealth çalıştırın. Sonucu doğruladıktan sonra SFC ile kontrol edin.");
        return Row(result.Success ? "Yorumlanamadi" : "Okunamadi", "Sağlık durumu doğrulanamadı", "Yönetici iznini ve CBS/DISM günlüklerini kontrol edin.");
    }

    private static List<HealthCheckItem> NetworkChecks()
    {
        var rows = new List<HealthCheckItem>();
        try
        {
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces().Where(a =>
                a.OperationalStatus == OperationalStatus.Up && a.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211))
            {
                var data = adapter.GetIPProperties();
                var addresses = data.UnicastAddresses.Where(x => x.Address.AddressFamily == AddressFamily.InterNetwork).ToArray();
                var linkLocal = addresses.Length > 0 && addresses.All(x => x.Address.ToString().StartsWith("169.254.", StringComparison.Ordinal));
                var gateway = data.GatewayAddresses.Count > 0;
                var missingDns = gateway && data.DnsAddresses.Count == 0;
                rows.Add(new(DateTime.Now, "Ağ", adapter.Name, missingDns || linkLocal ? "Uyari" : "Bilgi",
                    missingDns ? "DNS sunucusu görünmüyor" : linkLocal ? "Yalnız yerel bağlantı IPv4 adresi" : "Bağdaştırıcı etkin",
                    $"IPv4 adres sayısı {addresses.Length}, DNS sunucu sayısı {data.DnsAddresses.Count}, ağ geçidi sayısı {data.GatewayAddresses.Count}. " +
                    (linkLocal || missingDns ? "İnternet için kullanılan bağlantıysa DHCP ve DNS ayarlarını kontrol edin. Özel ağlarda bu yapılandırma kasıtlı olabilir." : "İnternet erişimi sınanmadı.")));
            }
            if (rows.Count == 0) rows.Add(new(DateTime.Now, "Ağ", "Bağdaştırıcılar", "Bilgi", "Etkin Ethernet veya Wi-Fi bulunamadı", "Çevrimdışı çalışma veya başka bağlantı türü mümkün."));
        }
        catch (NetworkInformationException ex) { rows.Add(new(DateTime.Now, "Ağ", "Bağdaştırıcılar", "Okunamadi", "Ağ bilgisi eksik", ex.Message)); }
        return rows;
    }
}
