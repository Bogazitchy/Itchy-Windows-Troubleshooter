using System.Text.Json;
using ItchyWindowsTroubleshooter.Models;

namespace ItchyWindowsTroubleshooter.Services;

public sealed class SystemHealthAnalysisService
{
    private readonly ICommandRunner _runner;
    private readonly Func<string, Task> _log;

    public SystemHealthAnalysisService(ICommandRunner runner, Func<string, Task> log)
    {
        _runner = runner;
        _log = log;
    }

    public async Task<SystemHealthScanResult> ScanAsync(CancellationToken cancellationToken)
    {
        await _log("Sistem sagligi: disk/SMART, dump ayari, pagefile, bellek testi ve Windows bilesen deposu kontrol ediliyor.");
        var healthTask = _runner.RunPowerShellAsync(
            BuildHealthScript(),
            cancellationToken,
            false,
            "Sistem saglik denetimleri calistiriliyor", TimeSpan.FromSeconds(90));
        var deepTask = _runner.RunPowerShellAsync(DeepHealthScript, cancellationToken, false,
            "CBS, kurulum, hizmet ve dosya sistemi denetimleri", TimeSpan.FromSeconds(40));
        var dismTask = _runner.RunExecutableAsync(
            "dism.exe",
            "/Online /Cleanup-Image /CheckHealth /English",
            "DISM CheckHealth",
            cancellationToken,
            TimeSpan.FromMinutes(2));

        await Task.WhenAll(healthTask, dismTask, deepTask);
        var checks = ParseChecks((await healthTask).Output).ToList();
        var coverage = new List<ScanCoverageItem>();
        var healthResult = await healthTask;
        coverage.Add(new ScanCoverageItem(
            "Yerel sistem sagligi",
            healthResult.Success && checks.Count > 0 && checks.All(x => x.Availability == DataAvailability.Read) ? "Tamamlandi" : "Kismi",
            checks.Count,
            healthResult.Success ? "Disk, dump, pagefile, bellek ve yeniden baslatma durumu sorgulandi." : "Bazi yerel saglik verileri okunamadi."));

        var dism = await dismTask;
        var dismCheck = BuildDismCheck(dism);
        checks.Add(dismCheck.Status == "Yorumlanamadi"
            ? dismCheck with { Status = "Okunamadi", Detail = "DISM.log dosyasını inceleyin. " + dismCheck.Detail }
            : dismCheck);
        coverage.Add(new ScanCoverageItem(
            "Windows bilesen deposu",
            !dism.Success ? "Erisilemedi" : dismCheck.Status == "Yorumlanamadi" ? "Kismi" : "Tamamlandi",
            dism.Success ? 1 : 0,
            dism.Success ? "DISM /CheckHealth salt okunur denetimi tamamlandi." : "DISM denetimi tamamlanamadi; yonetici izni gerekebilir."));

        var deep = await deepTask;
        var rows = deep.Output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .SelectMany(ParseChecks).ToList();
        foreach (var category in new[] { "Windows hizmetleri", "Dosya sistemi", "CBS", "Kurulum", "Depolama olayları", "Windows Update" })
        {
            var items = rows.Where(x => x.Category == category).ToList();
            int read = items.Count(x => x.Availability == DataAvailability.Read);
            var state = read == 0 ? "Erisilemedi" : read < items.Count || !deep.Success ? "Kismi" : "Tamamlandi";
            if (items.Count == 0)
                items.Add(new HealthCheckItem(DateTime.Now, category, category, "Okunamadi", "Sonuç alınamadı",
                    $"Süre sınırı veya erişim hatası olabilir (kod {deep.ExitCode}). Yönetici izniyle yeniden deneyin."));
            checks.AddRange(items);
            coverage.Add(new ScanCoverageItem(category, state, read,
                $"{read}/{items.Count} denetim okundu. " + (state == "Tamamlandi" ? "Ayrıntılar sağlık satırlarında." : "Eksik veriler sağlıklı kabul edilmedi.")));
        }
        return new SystemHealthScanResult(checks, coverage);
    }

    // Emit one JSON object per line so completed checks survive a later timeout.
    private const string DeepHealthScript = """
        $ErrorActionPreference = 'Stop'
        function Row($group,$key,$state,$value,$detail) {
          [pscustomobject]@{ ObservedAt=(Get-Date).ToString('o'); Category=$group; Component=$key
            Status=$state; Value=$value; Detail=$detail } | ConvertTo-Json -Compress
        }
        function Failed($group,$key,$err) {
          Row $group $key 'Okunamadi' 'Erişilemedi' "Yönetici iznini ve veri kaynağını kontrol edin. $($err.Exception.Message)"
        }

        $group = 'Windows hizmetleri'
        $core = 'RpcSs','DcomLaunch','EventLog','Winmgmt','Power','Schedule','PlugPlay','CryptSvc'
        $names = $core + @('TrustedInstaller','wuauserv','BITS','msiserver','VSS','UsoSvc')
        try {
          $filter = ($names | ForEach-Object { "Name='$_'" }) -join ' OR '
          $services = @(Get-CimInstance Win32_Service -Filter $filter -OperationTimeoutSec 6)
          foreach ($name in $names) {
            $svc = $services | Where-Object Name -eq $name
            if (!$svc) {
              Row $group $name 'Okunamadi' 'Hizmet bulunamadı' 'Windows sürümünü ve hizmet kaydını services.msc üzerinden doğrulayın.'
              continue
            }
            $state = 'Normal'
            $tip = 'İstek üzerine çalışan hizmetler boşta durabilir.'
            if ($svc.StartMode -eq 'Disabled' -or ($name -in $core -and $svc.State -eq 'Stopped')) {
              $state = if ($name -in @('RpcSs','DcomLaunch','EventLog') -and $svc.State -eq 'Stopped') { 'Kritik' } else { 'Uyari' }
              $tip = 'Hizmet bağımlılıklarını, kurum ilkesini ve Sistem günlüğündeki Service Control Manager olaylarını karşılaştırın.'
            } elseif ($svc.State -ne 'Running' -and $svc.State -ne 'Stopped') {
              $state = 'Bilgi'
              $tip = 'Geçiş durumu sürerse hizmet günlüğünü inceleyin.'
            }
            Row $group $name $state "$($svc.State) / $($svc.StartMode)" "$($svc.DisplayName); çıkış kodu: $($svc.ExitCode). $tip"
          }
        } catch { Failed $group 'Win32_Service' $_ }

        $group = 'Dosya sistemi'
        try {
          $volumes = @(Get-CimInstance Win32_Volume -Filter 'DriveType=3 AND DriveLetter IS NOT NULL' -OperationTimeoutSec 6)
          if ($env:SystemDrive -notin $volumes.DriveLetter) {
            Row $group 'Sistem birimi' 'Okunamadi' $env:SystemDrive 'Disk Yönetimi üzerinden Windows birimini doğrulayın.'
          }
          foreach ($v in $volumes) {
            $drive = $v.DriveLetter
            if (!$v.Capacity -or $null -eq $v.FreeSpace) {
              Row $group "Boş alan $drive" 'Okunamadi' 'Kapasite bilinmiyor' 'Birimin bağlı ve kilidinin açık olduğunu doğrulayın.'
            } else {
              $gb = $v.FreeSpace / 1GB
              $pct = 100 * $gb / ($v.Capacity / 1GB)
              $state = if ($gb -lt 1 -and $pct -lt 5) { 'Kritik' } elseif (($drive -eq $env:SystemDrive -and $gb -lt 10) -or ($gb -lt 5 -and $pct -lt 10)) { 'Uyari' } else { 'Normal' }
              Row $group "Boş alan $drive" $state ('{0:N2} GB (%{1:N1})' -f $gb,$pct) "$($v.FileSystem); güncelleme ve döküm için alan azsa Ayarlar > Depolama bölümünü inceleyin."
            }
            if ($v.FileSystem -eq 'NTFS') {
              $key = "NTFS DirtyBit $drive"
              if ($null -eq $v.DirtyBitSet) {
                Row $group $key 'Okunamadi' 'Durum bilinmiyor' "fsutil dirty query $drive ile doğrulayın."
              } elseif ($v.DirtyBitSet) {
                Row $group $key 'Uyari' 'Denetim gerekli' "Ani kapanma da bu işareti bırakabilir. Önce yedek alın; chkdsk $drive /scan ile doğrulayın."
              } else {
                Row $group $key 'Normal' 'İşaret yok' 'Bu sonuç tam dosya sistemi testi değildir.'
              }
            }
          }
        } catch { Failed $group 'Win32_Volume' $_ }

        function LogTail($group,$key,$path,$pattern,$tip) {
          try {
            $file = Get-Item -LiteralPath $path
            $hit = Get-Content -LiteralPath $path -Tail 1500 | Where-Object { $_ -match $pattern } | Select-Object -Last 1
            $stamp = $file.LastWriteTime.ToString('yyyy-MM-dd HH:mm')
            $state = if ($hit -and $file.LastWriteTime -ge (Get-Date).AddDays(-14)) { 'Uyari' } else { 'Bilgi' }
            $value = if ($hit) { 'Geçmiş hata kaydı' } else { 'Son 1500 satırda eşleşme yok' }
            $sample = ([string]$hit -replace '\s+',' ').Trim()
            Row $group $key $state $value "$path (son yazma: $stamp). $tip Aktif arıza kanıtı değildir. $($sample.Substring(0,[Math]::Min(400,$sample.Length)))"
          } catch [System.Management.Automation.ItemNotFoundException] {
            Row $group $key 'Bilgi' 'Günlük yok' "$path bulunamadı. $tip"
          } catch { Failed $group $key $_ }
        }
        LogTail 'CBS' 'CBS.log' "$env:windir\Logs\CBS\CBS.log" '\[SR\] Cannot repair|CSI Payload Corrupt|CBS_E_STORE_CORRUPTION|0x80073712|0x800f081f' 'Kod ve saati son DISM/SFC sonucu ile karşılaştırın.'
        LogTail 'Kurulum' 'Panther setuperr.log' "$env:windir\Panther\setuperr.log" '\bError\b|0x[8c][0-9a-f]{7}' 'Aynı saatteki setupact.log satırlarından aşamayı doğrulayın.'

        function Events($group,$key,$filter,$tip) {
          $filter.StartTime = (Get-Date).AddDays(-14)
          try {
            $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents 30)
            $last = $events[0]
            $msg = ([string]$last.Message -replace '\s+',' ').Trim()
            $info = "$($last.TimeCreated) $($last.ProviderName) ID $($last.Id)"
            Row $group $key 'Uyari' "$($events.Count) kayıt (sınır 30)" "Son: $info. $tip $($msg.Substring(0,[Math]::Min(360,$msg.Length)))"
          } catch {
            if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
              Row $group $key 'Bilgi' 'Son 14 günde eşleşme yok' "$($filter.LogName): mevcut kayıtlarla sınırlıdır."
            } else { Failed $group $key $_ }
          }
        }
        Events 'Kurulum' 'Setup' @{LogName='Setup';Level=1,2} 'Paket adını CBS.log ile karşılaştırın.'
        Events 'Kurulum' 'MsiInstaller' @{LogName='Application';ProviderName='MsiInstaller';Id=11708} 'Ürünün sonraki kurulum sonucunu kontrol edin.'
        Events 'Windows Update' 'WindowsUpdateClient' @{LogName='System';ProviderName='Microsoft-Windows-WindowsUpdateClient';Id=20} 'KB ve hata kodunu güncelleştirme geçmişiyle karşılaştırın; sonra başarılı olmuş olabilir.'
        Events 'Depolama olayları' 'Disk IO' @{LogName='System';ProviderName='disk';Id=7,11,51,153,157} 'Yedek alın; disk numarasını ve bağlantıyı doğrulayın. Tek olay BSOD nedenini kanıtlamaz.'
        Events 'Depolama olayları' 'NTFS' @{LogName='System';ProviderName='*Ntfs';Id=55,98,140;Level=1,2,3} 'Etkilenen birimi yedekleyip dosya sistemi taramasıyla doğrulayın.'
        """;

    private static string BuildHealthScript()
    {
        return """
            $checks = [System.Collections.Generic.List[object]]::new()
            function Add-Check($category, $component, $status, $value, $detail) {
              $checks.Add([pscustomobject]@{
                ObservedAt=(Get-Date).ToString('o'); Category=[string]$category; Component=[string]$component
                Status=[string]$status; Value=[string]$value; Detail=[string]$detail
              }) | Out-Null
            }

            try {
              $crash = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' -ErrorAction Stop
              $dumpNames = @{ 0='Kapali'; 1='Tam bellek dokumu'; 2='Kernel bellek dokumu'; 3='Kucuk bellek dokumu'; 7='Otomatik bellek dokumu' }
              $dumpType = if ($dumpNames.ContainsKey([int]$crash.CrashDumpEnabled)) { $dumpNames[[int]$crash.CrashDumpEnabled] } else { "Bilinmeyen ($($crash.CrashDumpEnabled))" }
              $dumpStatus = if ([int]$crash.CrashDumpEnabled -eq 0) { 'Uyari' } else { 'Normal' }
              Add-Check 'Cokme Kaydi' 'Windows dump yapilandirmasi' $dumpStatus $dumpType "MinidumpDir: $($crash.MinidumpDir); LogEvent: $($crash.LogEvent); AlwaysKeepMemoryDump: $($crash.AlwaysKeepMemoryDump)"
            } catch {
              Add-Check 'Cokme Kaydi' 'Windows dump yapilandirmasi' 'Okunamadi' 'Erisilemedi' $_.Exception.Message
            }

            try {
              $pageFiles = @(Get-CimInstance Win32_PageFileUsage -ErrorAction Stop)
              if ($pageFiles.Count -eq 0) {
                Add-Check 'Bellek' 'Pagefile' 'Uyari' 'Yapilandirilmamis' 'Pagefile olmamasi dump yazimini ve bellek baskisi altindaki kararliligi etkileyebilir.'
              } else {
                $total = ($pageFiles | Measure-Object AllocatedBaseSize -Sum).Sum
                $names = ($pageFiles | ForEach-Object { $_.Name }) -join ', '
                Add-Check 'Bellek' 'Pagefile' 'Normal' "$total MB" $names
              }
            } catch {
              Add-Check 'Bellek' 'Pagefile' 'Okunamadi' 'Erisilemedi' $_.Exception.Message
            }

            $storageRead = $false
            try {
              $physicalDisks = @(Get-PhysicalDisk -ErrorAction Stop)
              foreach ($disk in $physicalDisks) {
                $storageRead = $true
                $operational = (@($disk.OperationalStatus) -join ', ')
                $status = if ($disk.HealthStatus -eq 'Healthy' -and $operational -match 'OK') { 'Normal' } elseif ($disk.HealthStatus -eq 'Unhealthy') { 'Kritik' } else { 'Uyari' }
                $detailParts = [System.Collections.Generic.List[string]]::new()
                $detailParts.Add("Media: $($disk.MediaType); Bus: $($disk.BusType); Operational: $operational") | Out-Null
                try {
                  $counter = $disk | Get-StorageReliabilityCounter -ErrorAction Stop
                  if ($null -ne $counter.Temperature) { $detailParts.Add("Sicaklik: $($counter.Temperature) C") | Out-Null }
                  if ($null -ne $counter.Wear) { $detailParts.Add("Asinma: $($counter.Wear)%") | Out-Null }
                  if ($null -ne $counter.ReadErrorsTotal) { $detailParts.Add("Okuma hatasi: $($counter.ReadErrorsTotal)") | Out-Null }
                  if ($null -ne $counter.WriteErrorsTotal) { $detailParts.Add("Yazma hatasi: $($counter.WriteErrorsTotal)") | Out-Null }
                  if ($counter.ReadErrorsTotal -gt 0 -or $counter.WriteErrorsTotal -gt 0) { if ($status -eq 'Normal') { $status = 'Uyari' } }
                } catch { Add-Check 'Depolama' "$($disk.FriendlyName) sayaçları" 'Okunamadi' 'Erisilemedi' $_.Exception.Message }
                Add-Check 'Depolama' $disk.FriendlyName $status "$($disk.HealthStatus), $([math]::Round($disk.Size / 1GB, 1)) GB" ($detailParts -join '; ')
              }
            } catch { Add-Check 'Depolama' 'Get-PhysicalDisk' 'Okunamadi' 'Erisilemedi' $_.Exception.Message }

            if (-not $storageRead) {
              try {
                @(Get-CimInstance Win32_DiskDrive -ErrorAction Stop) | ForEach-Object {
                  $status = if ($_.Status -eq 'OK') { 'Normal' } else { 'Uyari' }
                  Add-Check 'Depolama' $_.Model $status "$($_.Status), $([math]::Round($_.Size / 1GB, 1)) GB" "Arabirim: $($_.InterfaceType); Get-PhysicalDisk verisi kullanilamadi."
                }
              } catch {
                Add-Check 'Depolama' 'Fiziksel disk sagligi' 'Okunamadi' 'Erisilemedi' $_.Exception.Message
              }
            }

            try {
              $smart = @(Get-CimInstance -Namespace root\wmi -ClassName MSStorageDriver_FailurePredictStatus -ErrorAction Stop)
              $failed = @($smart | Where-Object { $_.PredictFailure })
              if ($failed.Count -gt 0) {
                Add-Check 'Depolama' 'SMART ariza tahmini' 'Kritik' "$($failed.Count) aygit ariza tahmini bildirdi" (($failed | ForEach-Object { $_.InstanceName }) -join '; ')
              } elseif ($smart.Count -gt 0) {
                Add-Check 'Depolama' 'SMART ariza tahmini' 'Normal' "$($smart.Count) aygit, ariza tahmini yok" 'Bu sinyal tam yuzey testi yerine gecmez.'
              } else {
                Add-Check 'Depolama' 'SMART ariza tahmini' 'Bilgi' 'Veri sunulmadi' 'NVMe/RAID denetleyicileri bu eski SMART arabirimini sunmayabilir.'
              }
            } catch {
              Add-Check 'Depolama' 'SMART ariza tahmini' 'Bilgi' 'Okunamadi' 'Denetleyici SMART tahmin arabirimini sunmuyor olabilir.'
            }

            try {
              $memoryEvent = Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-MemoryDiagnostics-Results'; Id=1101,1201} -MaxEvents 1 -ErrorAction Stop
              $message = [string]$memoryEvent.Message
              $status = if ($message -match 'detected hardware problems|hardware problems were detected|donan.m sorun') { 'Kritik' } elseif ($message -match 'no errors|no memory errors|hata alg.lanmad.|sorun alg.lanmad.') { 'Normal' } else { 'Bilgi' }
              Add-Check 'Bellek' 'Windows Bellek Tanilama' $status $memoryEvent.TimeCreated.ToString('dd.MM.yyyy HH:mm') (($message -replace '\s+',' ').Trim())
            } catch {
              Add-Check 'Bellek' 'Windows Bellek Tanilama' 'Bilgi' 'Sonuc bulunamadi' 'Windows Bellek Tanilama yakin zamanda calistirilmamis olabilir.'
            }

            $pending = [System.Collections.Generic.List[string]]::new()
            try {
            if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending.Add('Component Based Servicing') | Out-Null }
            if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending.Add('Windows Update') | Out-Null }
              $session = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop
              if ($session.PendingFileRenameOperations) { $pending.Add('Bekleyen dosya yeniden adlandirma') | Out-Null }
            Add-Check 'Windows' 'Bekleyen yeniden baslatma' $(if ($pending.Count -gt 0) { 'Uyari' } else { 'Normal' }) $(if ($pending.Count -gt 0) { 'Var' } else { 'Yok' }) $(if ($pending.Count -gt 0) { $pending -join ', ' } else { 'Bekleyen yeniden baslatma isareti bulunmadi.' })
            } catch { Add-Check 'Windows' 'Bekleyen yeniden baslatma' 'Okunamadi' 'Erisilemedi' $_.Exception.Message }

            try {
              $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
              $uptime = (Get-Date) - $os.LastBootUpTime
              Add-Check 'Windows' 'Sistem calisma suresi' 'Bilgi' "$([math]::Floor($uptime.TotalDays)) gun $($uptime.Hours) saat" "Son acilis: $($os.LastBootUpTime.ToString('dd.MM.yyyy HH:mm'))"
            } catch { Add-Check 'Windows' 'Sistem calisma suresi' 'Okunamadi' 'Erisilemedi' $_.Exception.Message }

            $checks | ConvertTo-Json -Depth 5 -Compress
            """;
    }

    public static HealthCheckItem BuildDismCheck(CommandResult result)
    {
        var normalized = result.Output.Replace("\r", " ").Replace("\n", " ");
        var detail = normalized.Length > 700 ? normalized[..700] + "..." : normalized;
        if (!result.Success)
        {
            return new HealthCheckItem(DateTime.Now, "Windows", "Bilesen deposu", "Okunamadi", $"Cikis kodu {result.ExitCode}", detail);
        }

        var corruption = normalized.Contains("component store corruption detected", StringComparison.OrdinalIgnoreCase) &&
                         !normalized.Contains("no component store corruption detected", StringComparison.OrdinalIgnoreCase);
        corruption |= normalized.Contains("The component store is repairable", StringComparison.OrdinalIgnoreCase) ||
                      normalized.Contains("The component store cannot be repaired", StringComparison.OrdinalIgnoreCase);
        if (!corruption && !normalized.Contains("No component store corruption detected", StringComparison.OrdinalIgnoreCase))
            return new HealthCheckItem(DateTime.Now, "Windows", "Bilesen deposu", "Yorumlanamadi", "Yanıt tanınmadı", detail);
        return new HealthCheckItem(
            DateTime.Now,
            "Windows",
            "Bilesen deposu",
            corruption ? "Uyari" : "Normal",
            corruption ? "Bozulma algilandi" : "Bozulma algilanmadi",
            detail);
    }

    private static IReadOnlyList<HealthCheckItem> ParseChecks(string output)
    {
        foreach (var line in output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).Reverse())
        {
            var candidate = line.Trim();
            if (!candidate.StartsWith('[') && !candidate.StartsWith('{'))
            {
                continue;
            }

            try
            {
                using var document = JsonDocument.Parse(candidate);
                var elements = document.RootElement.ValueKind == JsonValueKind.Array
                    ? document.RootElement.EnumerateArray().Select(x => x.Clone()).ToList()
                    : [document.RootElement.Clone()];
                return elements.Select(x => new HealthCheckItem(
                        ReadDate(x, "ObservedAt"),
                        ReadString(x, "Category"),
                        ReadString(x, "Component"),
                        ReadString(x, "Status"),
                        ReadString(x, "Value"),
                        ReadString(x, "Detail")))
                    .Where(x => !string.IsNullOrWhiteSpace(x.Component))
                    .ToList();
            }
            catch (JsonException)
            {
            }
        }

        return [];
    }

    private static string ReadString(JsonElement element, string name)
    {
        return element.TryGetProperty(name, out var value) && value.ValueKind != JsonValueKind.Null ? value.ToString() : "";
    }

    private static DateTime? ReadDate(JsonElement element, string name)
    {
        return DateTime.TryParse(ReadString(element, name), out var date) ? date : null;
    }
}
