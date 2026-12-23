using ItchyWindowsTroubleshooter.Models;
using System.Text;
using System.Text.Json;

namespace ItchyWindowsTroubleshooter.Services;

public sealed class RepairService
{
    private readonly ICommandRunner _runner;
    private readonly Dictionary<string, RepairPlan> _plans;

    public RepairService(ICommandRunner runner)
    {
        _runner = runner;
        _plans = BuildPlans().ToDictionary(x => x.Id);
    }

    public RepairPlan? GetPlan(string id) => _plans.TryGetValue(id, out var plan) ? plan : null;

    public static bool CanCancel(string id) => id is "dism-check" or "dism-scan" or "chkdsk-scan";

    public async Task<string> PreviewTempAsync(CancellationToken token)
    {
        var result = await _runner.RunPowerShellAsync(RepairScripts.TempPreview, token, false, "Geçici dosya önizlemesi");
        if (!result.Success) throw new InvalidOperationException(result.Output);
        var json = result.Output.Trim();
        using var document = JsonDocument.Parse(json);
        if (document.RootElement.ValueKind != JsonValueKind.Array) throw new InvalidOperationException("Önizleme okunamadı.");
        return json;
    }

    public async Task<RepairResult> RunAsync(string id, CancellationToken cancellationToken, string? drive = null, string? tempManifest = null)
    {
        var plan = GetPlan(id) ?? throw new InvalidOperationException("Bilinmeyen onarim.");
        var started = DateTime.Now;
        cancellationToken.ThrowIfCancellationRequested();
        var policy = CanCancel(id) ? CommandCancellationPolicy.StopProcessTree : CommandCancellationPolicy.WaitForCompletion;
        drive ??= System.IO.Path.GetPathRoot(Environment.SystemDirectory)?.TrimEnd('\\') ?? "";
        CommandResult result = id switch
        {
            "sfc" => await _runner.RunCmdAsync("sfc /scannow", cancellationToken, policy),
            "dism-check" => await _runner.RunCmdAsync("DISM /English /Online /Cleanup-Image /CheckHealth", cancellationToken),
            "dism-scan" => await _runner.RunCmdAsync(ScanHealth, cancellationToken),
            "dism-restore" => await _runner.RunCmdAsync("DISM /Online /Cleanup-Image /RestoreHealth", cancellationToken, policy),
            "chkdsk-scan" or "chkdsk-repair" or "chkdsk-surface" => await _runner.RunPowerShellAsync(RepairScripts.Disk(drive, id != "chkdsk-scan", id == "chkdsk-surface"), cancellationToken, policy: policy),
            "wu-reset" => await _runner.RunPowerShellAsync(RepairScripts.WindowsUpdateReset, cancellationToken, policy: policy),
            "network-reset" => await _runner.RunPowerShellAsync(RepairScripts.NetworkReset, cancellationToken, policy: policy),
            "dns" => await _runner.RunCmdAsync("ipconfig /flushdns", cancellationToken, policy),
            "store" => await _runner.RunCmdAsync("wsreset.exe", cancellationToken, policy),
            "defender" => await _runner.RunPowerShellAsync(DefenderScript, cancellationToken, policy: policy),
            "temp" when tempManifest is not null => await _runner.RunPowerShellAsync(RepairScripts.CleanTemp(Convert.ToBase64String(Encoding.UTF8.GetBytes(tempManifest))), cancellationToken, policy: policy),
            "temp" => throw new InvalidOperationException("Temizlik için dosya önizlemesi onaylanmalı."),
            "spooler" => await _runner.RunPowerShellAsync(SpoolerScript, cancellationToken, policy: policy),
            _ => throw new InvalidOperationException("Bilinmeyen onarim.")
        };

        var outcome = id switch
        {
            "dism-check" or "dism-scan" => RepairOutcomeParser.ParseDismHealth(result),
            "wu-reset" => RepairOutcomeParser.Parse(result,
                ["Hizmet wuauserv", "Hizmet bits", "Hizmet cryptsvc", "Yedek SoftwareDistribution", "Yedek catroot2"]),
            "sfc" or "dism-restore" => result.ExitCode == 3010 ? RepairOutcome.RestartRequired :
                result.Success && result.ExitCode == 0 ? RepairOutcome.Unverified : RepairOutcome.Failed,
            _ => RepairOutcomeParser.Parse(result)
        };
        var output = result.Output.Replace("\0", "");
        if (id is "sfc" or "dism-restore" && outcome == RepairOutcome.Unverified)
        {
            var label = id == "sfc" ? "SFC /verifyonly" : "DISM /ScanHealth";
            try
            {
                var check = id == "sfc"
                    ? await _runner.RunPowerShellAsync(RepairScripts.SfcVerify, cancellationToken, displayCommand: label, policy: policy)
                    : await _runner.RunCmdAsync(ScanHealth, cancellationToken, policy);
                outcome = id == "sfc" ? RepairOutcomeParser.ParseSfcVerification(check) : RepairOutcomeParser.ParseDismHealth(check);
                output = $"{label} (çıkış kodu: {check.ExitCode})\n{check.Output.Replace("\0", "")}\n\nOnarım çıktısı:\n{output}";
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                output = $"{label} çalıştırılamadı: {ex.Message}\n{output}";
            }
        }
        var summary = (id, outcome) switch
        {
            ("sfc", RepairOutcome.Succeeded) => "SFC son kontrolünde sistem dosyalarında bütünlük ihlali bulunmadı.",
            ("dism-check" or "dism-scan", RepairOutcome.Failed) when result.Success && output.Contains("component store is repairable", StringComparison.OrdinalIgnoreCase)
                => "Onarılabilir bozulma bulundu. DISM RestoreHealth ile onarın ve ardından SFC kontrolü yapın.",
            ("dism-check" or "dism-scan", RepairOutcome.Failed) when result.Success && output.Contains("component store cannot be repaired", StringComparison.OrdinalIgnoreCase)
                => "Bileşen deposu DISM ile onarılamıyor. Verileri yedekleyip uyumlu Windows medyasıyla yerinde onarımı değerlendirin.",
            ("dism-check", RepairOutcome.Succeeded) => "Kayıtlı bozulma işareti yok. Ayrıntılı tarama yapılmadı.",
            ("dism-scan" or "dism-restore", RepairOutcome.Succeeded) => "DISM ScanHealth bileşen deposunda bozulma bulmadı.",
            ("wu-reset", RepairOutcome.Succeeded) => "İki önbellek yedeği ve üç hizmetin önceki durumuna döndüğü doğrulandı. Güncelleme indirme ve kurma sınanmadı.",
            (_, RepairOutcome.RestartRequired) => "Bilgisayarı yeniden başlatın ve sonucu tekrar kontrol edin.",
            (_, RepairOutcome.Unverified) => "Sonuç doğrulanamadı. Çıktı kesin bir sonuç vermedi.",
            (_, RepairOutcome.PartiallySucceeded) => "Bazı adımlar tamamlanamadı. Aşağıdaki başarısız adımları inceleyin.",
            ("sfc", RepairOutcome.Failed) => @"SFC işlemi veya bütünlük kontrolü başarısız. Ayrıntılar: %windir%\Logs\CBS\CBS.log",
            ("dism-scan" or "dism-check" or "dism-restore", RepairOutcome.Failed) => @"DISM işlemi başarısız veya bozulma bulundu. Ayrıntılar: %windir%\Logs\DISM\dism.log",
            (_, RepairOutcome.Failed) => "İşlem başarısız. Aşağıdaki çıktıyı inceleyin.",
            _ => "İşlem adımları doğrulandı."
        };
        return new RepairResult(plan.Title, outcome is RepairOutcome.Succeeded or RepairOutcome.RestartRequired, result.ExitCode,
            $"Doğrulama: {summary}\n\n{output}", started, DateTime.Now) { Outcome = outcome };
    }

    private const string ScanHealth = "DISM /English /Online /Cleanup-Image /ScanHealth";

    private static IReadOnlyList<RepairPlan> BuildPlans()
    {
        return
        [
            new("sfc", "SFC Taramasi", "Windows sistem dosyalarini kontrol eder ve bozuk dosyalari onarmaya calisir.", "Guvenli sistem araci.", "10-45 dakika", "Genelde gerekmez.", "Gerekir."),
            new("dism-check", "DISM CheckHealth", "Windows imajinda bozulma isareti olup olmadigini hizlica kontrol eder.", "Guvenli okuma agirlikli kontrol.", "1-5 dakika", "Gerekmez.", "Gerekir."),
            new("dism-scan", "DISM ScanHealth", "Windows imajini daha detayli tarar.", "Guvenli kontrol.", "5-30 dakika", "Gerekmez.", "Gerekir."),
            new("dism-restore", "DISM RestoreHealth", "Windows imajindaki bozulmalari onarmaya calisir. Internet gerekebilir.", "Guvenli ama sistem bilesenlerini onarir.", "10-60 dakika", "Bazen gerekir.", "Gerekir."),
            new("chkdsk-scan", "CHKDSK Kontrolu", "Sistem diskinde dosya sistemi hatalarini kontrol eder.", "Guvenli tarama.", "5-30 dakika", "Gerekmez.", "Gerekir."),
            new("chkdsk-repair", "CHKDSK /f", "Seçilen NTFS birimini onarır; kilitliyse açılışa zamanlar. Zamanlama WMI dönüş koduyla doğrulanır.", "Dosya sistemini değiştirir.", "Dakikalar veya saatler", "Kilitli birimde gerekir.", "Gerekir."),
            new("chkdsk-surface", "CHKDSK /r", "Seçilen NTFS biriminde bozuk sektörleri tarar ve okunabilir veriyi kurtarmayı dener; /f işlemini içerir.", "Uzun disk işlemi; önce önemli verileri yedekleyin.", "Saatler", "Kilitli birimde gerekir.", "Gerekir."),
            new("wu-reset", "Windows Update Reset", "Update servislerini durdurur, SoftwareDistribution ve catroot2 klasorlerini yeniden adlandirir, servisleri baslatir.", "Guvenli ama update gecici onbellegini sifirlar.", "3-10 dakika", "Bazen gerekir.", "Gerekir."),
            new("network-reset", "Ag Onarimi", "DNS, Winsock ve IP yiginini sifirlar.", "Guvenli ama ag ayarlari yeniden baslatma isteyebilir.", "1-5 dakika", "Gerekebilir.", "Gerekir."),
            new("dns", "DNS Temizle", "DNS onbellegini temizler.", "Guvenli.", "Saniyeler", "Gerekmez.", "Gerekmez."),
            new("store", "Windows Store Cache Reset", "Microsoft Store onbellegini sifirlar.", "Guvenli.", "1-3 dakika", "Gerekmez.", "Gerekmez."),
            new("defender", "Defender Hizli Tarama", "Microsoft Defender hizli taramasi baslatir.", "Guvenli.", "5-30 dakika", "Gerekmez.", "Gerekebilir."),
            new("temp", "Gecici Dosya Temizleme", "Kullanici temp ve Windows temp icindeki silinebilen gecici dosyalari temizler. Registry temizlemez.", "Guvenli sinirli temizlik.", "1-10 dakika", "Gerekmez.", "Windows temp icin gerekebilir."),
            new("spooler", "Yazici Spooler Onarimi", "Yazdirma kuyrugunu temizler ve Print Spooler servisini yeniden baslatir.", "Kuyruktaki bekleyen isleri siler.", "1-3 dakika", "Gerekmez.", "Gerekir.")
        ];
    }

    private const string DefenderScript = """
        $mp = Join-Path $env:ProgramFiles "Windows Defender\MpCmdRun.exe"
        if (Test-Path $mp) { & $mp -Scan -ScanType 1; exit $LASTEXITCODE } else { Start-MpScan -ScanType QuickScan -ErrorAction Stop }
        """;

    private const string SpoolerScript = """
        Stop-Service Spooler -Force -ErrorAction Stop
        try {
          Get-ChildItem -LiteralPath "$env:SystemRoot\\System32\\spool\\PRINTERS" -File -ErrorAction Stop | Remove-Item -Force -ErrorAction Stop
        } finally { Start-Service Spooler -ErrorAction Stop }
        (Get-Service Spooler).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
        Write-Output "Spooler Running; kuyruk temizleme komutu tamamlandı."
        """;
}
