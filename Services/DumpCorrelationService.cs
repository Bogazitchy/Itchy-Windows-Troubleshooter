using ItchyWindowsTroubleshooter.Models;

namespace ItchyWindowsTroubleshooter.Services;

public sealed class DumpCorrelationService
{
    public CrossDumpAnalysisResult Analyze(
        IReadOnlyList<DumpAnalysisItem> dumps,
        IReadOnlyList<EventRecordItem> events)
    {
        if (dumps.Count == 0) return CrossDumpAnalysisResult.Empty;

        var patterns = BuildPatterns(dumps);
        var scores = ScoreCategories(dumps, events);
        var candidates = scores
            .Where(x => x.Value.Score >= 20)
            .Select(x => BuildCandidate(x.Key, x.Value))
            .OrderByDescending(x => x.EvidenceScore)
            .ThenBy(x => x.Title)
            .ToList();
        var summary = BuildSummary(dumps);
        var commonPattern = BuildCommonPattern(dumps, patterns);
        var diagnosis = BuildDiagnosis(dumps, candidates);
        var evidenceSummary = string.Join(Environment.NewLine, patterns.Select(x => $"- {x.Evidence}"));
        var interpretation = string.Join(Environment.NewLine, patterns.Select(x => $"- {x.Interpretation}"));
        var steps = BuildTroubleshootingSteps(candidates, dumps);
        return new CrossDumpAnalysisResult(
            summary,
            commonPattern,
            diagnosis,
            string.IsNullOrWhiteSpace(evidenceSummary) ? "Ortak dogrudan kanit bulunamadi." : evidenceSummary,
            string.IsNullOrWhiteSpace(interpretation) ? "Dump'lar arasinda teknik yorum uretecek ortak desen sinirli." : interpretation,
            candidates,
            patterns,
            steps);
    }

    public IReadOnlyList<RootCauseCandidate> AnalyzeSingle(DumpAnalysisItem dump)
    {
        return Analyze([dump], []).Candidates;
    }

    private static IReadOnlyList<RecurringPattern> BuildPatterns(IReadOnlyList<DumpAnalysisItem> dumps)
    {
        var patterns = new List<RecurringPattern>();
        foreach (var group in dumps.SelectMany(d => new[] { d.FailureIdHash, d.FailureBucket, d.SymbolName }
                     .Where(s => !string.IsNullOrWhiteSpace(s) && !s.Equals("Bilinmiyor", StringComparison.OrdinalIgnoreCase))
                     .Distinct(StringComparer.OrdinalIgnoreCase).Select(s => (Dump: d, Key: s)))
                 .GroupBy(x => x.Key, StringComparer.OrdinalIgnoreCase)
                 .Where(g => g.Count() >= 2).OrderByDescending(g => g.Count()).Take(5))
            patterns.Add(new("Tekrarlayan imza",
                $"{group.Count()}/{dumps.Count} döküm: {group.Key} ({string.Join(", ", group.Take(3).Select(x => x.Dump.FileName))}).",
                "Aynı imza karşılaştırmayı kolaylaştırır; tek başına ortak nedeni doğrulamaz."));

        var exceptionGroups = dumps.Where(x => !string.IsNullOrWhiteSpace(x.ExceptionCode))
            .GroupBy(x => x.ExceptionCode, StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(x => x.Count())
            .ToList();
        foreach (var group in exceptionGroups.Where(x => x.Count() >= 2))
        {
            var name = group.Select(x => x.ExceptionName).FirstOrDefault(x => !string.IsNullOrWhiteSpace(x)) ?? "Exception";
            patterns.Add(new RecurringPattern(
                "Tekrarlayan exception",
                $"{group.Count()}/{dumps.Count} dump: {group.Key} {name}.",
                group.Key.Equals("0xC0000005", StringComparison.OrdinalIgnoreCase)
                    ? "Kernel modunda gecersiz bellek adresine erisim sinifi tekrar ediyor."
                    : "Ayni exception sinifi birden fazla cokmede goruluyor."));
        }

        var attemptedGroups = dumps.Where(x => !string.IsNullOrWhiteSpace(x.AttemptedAddress))
            .GroupBy(x => x.AttemptedAddress, StringComparer.OrdinalIgnoreCase)
            .Where(x => x.Count() >= 2)
            .OrderByDescending(x => x.Count());
        foreach (var group in attemptedGroups)
        {
            patterns.Add(new RecurringPattern(
                "Tekrarlayan pointer deseni",
                $"{group.Count()} dump ayni erisilmeye calisilan adresi gosteriyor: {group.Key}.",
                group.Any(x => x.InvalidPointerIndicators.Count > 0)
                    ? "Tekrarlayan ve debugger kanıtıyla geçersiz görünen pointer deseni sürücü/bellek kararlılığı incelemesini destekler."
                    : "Aynı hedef adres tekrarlanıyor; adresin geçersizliği veya kök neden tek başına doğrulanmaz."));
        }

        var processes = DistinctMeaningful(dumps.Select(x => x.ProcessName));
        if (processes.Count >= 2)
        {
            patterns.Add(new RecurringPattern(
                "Farkli aktif islemler",
                $"Cokmeler {processes.Count} farkli process sirasinda olustu: {string.Join(", ", processes.Take(6))}.",
                "PROCESS_NAME yalnizca cokme aninda aktif islemdir; farkli uygulamalarda ayni sorun sinifi tek bir kullanici uygulamasini zayif kok neden yapar."));
        }

        foreach (var group in Drivers(dumps))
        {
            var driver = group.First().Driver;
            var direct = group.Count(x => x.Driver.DirectFault);
            var frames = group.Sum(x => x.Driver.StackOccurrences);
            patterns.Add(new("Sürücü rolü",
                $"{driver.DriverName} ({driver.DisplayName}, {driver.Category}): {group.Count()}/{dumps.Count} döküm, {frames} yığın karesi, {direct} adres eşleşmesi. " +
                string.Join("; ", group.Take(4).Select(x => $"{x.Dump.FileName}: {Role(x.Driver)}{(x.Dump.SymbolsIncomplete ? " (eksik sembol)" : "")}")),
                direct == 0 ? "Adres doğrulaması yok; yığın veya isim tek başına neden değildir."
                    : "Hata konumu önceki bir bellek bozulmasının sonucu da olabilir."));
        }
        return patterns;
    }

    private static string Role(StackDriverEvidence d) => d.DirectFault ? "hata adresi"
        : d.ProbablyCausedBy ? "WinDbg tahmini" : d.IsImageName || d.IsModuleName ? "IMAGE/MODULE" : "yalnız yığın";

    private static IEnumerable<IGrouping<string, (DumpAnalysisItem Dump, StackDriverEvidence Driver)>> Drivers(IReadOnlyList<DumpAnalysisItem> dumps) =>
        dumps.SelectMany(d => d.ImportantThirdPartyDrivers.Where(x => x.IsThirdParty)
            .OrderByDescending(x => x.DirectFault).ThenByDescending(x => x.ProbablyCausedBy)
            .DistinctBy(x => x.DriverName, StringComparer.OrdinalIgnoreCase).Select(x => (Dump: d, Driver: x)))
            .GroupBy(x => x.Driver.DriverName, StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(g => g.Count(x => x.Driver.DirectFault && !x.Dump.SymbolsIncomplete))
            .ThenByDescending(g => g.Count(x => x.Driver.DirectFault || x.Driver.ProbablyCausedBy))
            .ThenByDescending(g => g.Count());

    private static Dictionary<RootCauseCategory, CategoryScore> ScoreCategories(
        IReadOnlyList<DumpAnalysisItem> dumps,
        IReadOnlyList<EventRecordItem> events)
    {
        var scores = Enum.GetValues<RootCauseCategory>().ToDictionary(x => x, _ => new CategoryScore());
        var allDrivers = dumps.SelectMany(x => x.ImportantThirdPartyDrivers).ToList();
        var distinctDrivers = allDrivers.Select(x => x.DriverName).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var exceptionAv = dumps.Count(x => x.ExceptionCode.Equals("0xC0000005", StringComparison.OrdinalIgnoreCase));
        var distinctProcesses = DistinctMeaningful(dumps.Select(x => x.ProcessName)).Count;
        var distinctBugChecks = dumps.Select(x => x.BugCheckCode).Where(x => !string.IsNullOrWhiteSpace(x)).Distinct(StringComparer.OrdinalIgnoreCase).Count();

        foreach (var dump in dumps)
        {
            if (BugCheckKnowledgeBase.IsVideoBugCheck(dump.BugCheckCode)) Add(scores, RootCauseCategory.GraphicsDriver, 35, $"{dump.FileName}: {dump.BugCheckCode} video bugcheck ailesinde.");

            if (dump.MemoryCorruptionIndicators.Count > 0) Add(scores, RootCauseCategory.MemoryInstability, 3, $"{dump.FileName}: {string.Join(", ", dump.MemoryCorruptionIndicators.Take(2))}.");
            if (dump.InvalidPointerIndicators.Count > 0) Add(scores, RootCauseCategory.MemoryInstability, 7, $"{dump.FileName}: debugger kanitli gecersiz pointer deseni.");
            if (BugCheckKnowledgeBase.IsMemoryBugCheck(dump.BugCheckCode)) Add(scores, RootCauseCategory.MemoryInstability, 20, $"{dump.FileName}: bellek bozulmasi bugcheck ailesi.");
            if (BugCheckKnowledgeBase.NormalizeCode(dump.BugCheckCode) is "0x124" or "0x101" or "0x12B")
            {
                if (BugCheckKnowledgeBase.NormalizeCode(dump.BugCheckCode) == "0x101") Add(scores, RootCauseCategory.CpuInstability, 28, $"{dump.FileName}: CPU/donanim bugcheck ailesi.");
                Add(scores, RootCauseCategory.Hardware, 40, $"{dump.FileName}: {dump.BugCheckCode} donanım yolu; bileşen belirsiz.");
            }
            if (BugCheckKnowledgeBase.IsStorageBugCheck(dump.BugCheckCode)) Add(scores, RootCauseCategory.Storage, 35, $"{dump.FileName}: depolama bugcheck ailesi.");
            if (dump.BugCheckCode.Equals("0x9F", StringComparison.OrdinalIgnoreCase) || dump.BugCheckCode.Equals("0x14F", StringComparison.OrdinalIgnoreCase))
            {
                Add(scores, RootCauseCategory.Power, 35, $"{dump.FileName}: guc durumu/watchdog bugcheck ailesi.");
            }

        }

        foreach (var group in Drivers(dumps))
        {
            var best = group.OrderByDescending(x => x.Driver.DirectFault && !x.Dump.SymbolsIncomplete)
                .ThenByDescending(x => x.Driver.DirectFault).ThenByDescending(x => x.Driver.ProbablyCausedBy)
                .ThenByDescending(x => x.Driver.IsImageName || x.Driver.IsModuleName).First();
            var driver = best.Driver;
            var category = driver.Category switch
            {
                "Graphics" => RootCauseCategory.GraphicsDriver,
                "Network" or "NetworkFilter" => RootCauseCategory.NetworkDriver,
                "Storage" => RootCauseCategory.Storage,
                "Security" or "Security/AntiCheat" => RootCauseCategory.SecurityOrAntiCheatDriver,
                _ => RootCauseCategory.KernelDriverConflict
            };
            var verified = group.Count(x => x.Driver.DirectFault && !x.Dump.SymbolsIncomplete);
            var weight = verified > 0 ? 80 : driver.DirectFault ? 45 : driver.ProbablyCausedBy ? 35
                : driver.IsImageName || driver.IsModuleName ? 22 : 0;
            var score = scores[category];
            if (weight == 0 || weight <= score.DriverWeight) continue;
            score.DriverWeight = weight;
            score.Driver = driver.DriverName;
            score.Evidence.Insert(0, $"{best.Dump.FileName}: {driver.DriverName} ({driver.DisplayName}), {Role(driver)} { (driver.DirectFault ? best.Dump.FaultingAddress : "") }; sembol eksikliği bildirilmeden adres eşleşmesi {verified}/{dumps.Count}.");
            score.Rules.Add(verified > 0 ? category == RootCauseCategory.GraphicsDriver ? "gpu.address.verified" : "driver.address.verified"
                : driver.DirectFault ? "driver.address.symbols-missing" : "driver.hint");
        }

        if (exceptionAv >= 2)
        {
            var ratio = exceptionAv == dumps.Count ? 35 : 25;
            Add(scores, RootCauseCategory.MemoryInstability, ratio, $"{exceptionAv}/{dumps.Count} dump 0xC0000005 Access Violation.");
            if (distinctDrivers.Count >= 2) Add(scores, RootCauseCategory.KernelDriverConflict, 20, $"{exceptionAv}/{dumps.Count} dump ayni kernel bellek erisim sinifinda.");
        }
        if (distinctBugChecks >= 2 && exceptionAv >= 2) Add(scores, RootCauseCategory.MemoryInstability, 14, "Farkli stop code'larda ayni erisim ihlali tekrar ediyor.");
        if (distinctProcesses >= 2 && exceptionAv >= 2)
        {
            Add(scores, RootCauseCategory.MemoryInstability, 12, "Ayni bellek erisim sinifi farkli process'lerde olustu.");
            if (distinctDrivers.Count >= 2) Add(scores, RootCauseCategory.KernelDriverConflict, 14, "Farkli kullanici process'lerinde ortak kernel sorun sinifi.");
        }
        var correlatedEvents = events.Where(item => item.TimeCreated.HasValue && dumps.Any(dump =>
            dump.CreatedAt.HasValue && Math.Abs((item.TimeCreated.Value - dump.CreatedAt.Value).TotalMinutes) <= 20));
        foreach (var item in correlatedEvents)
        {
            if (item.Id == 41 && item.Provider.Contains("Kernel-Power", StringComparison.OrdinalIgnoreCase)) continue;
            if (item.Provider.Contains("WHEA", StringComparison.OrdinalIgnoreCase))
            {
                Add(scores, RootCauseCategory.Hardware, 25, $"WHEA-Logger Event {item.Id}.");
                if (item.Message.Contains("processor", StringComparison.OrdinalIgnoreCase) || item.Message.Contains("işlemci", StringComparison.OrdinalIgnoreCase))
                    Add(scores, RootCauseCategory.CpuInstability, 15, $"WHEA CPU belirtisi: Event {item.Id}.");
                if (item.Message.Contains("memory", StringComparison.OrdinalIgnoreCase) || item.Message.Contains("bellek", StringComparison.OrdinalIgnoreCase))
                    Add(scores, RootCauseCategory.MemoryInstability, 10, $"WHEA bellek belirtisi: Event {item.Id}.");
            }
            if (IsDisplay(item.Provider)) Add(scores, RootCauseCategory.GraphicsDriver, 15, $"{item.Provider} Event {item.Id} dump doneminde kayitli.");
            if (IsStorage(item.Provider)) Add(scores, RootCauseCategory.Storage, 18, $"{item.Provider} Event {item.Id} dump doneminde kayitli.");
            // Kernel-Power 41 yalnizca beklenmeyen kapanma kanitidir; skor uretmez.
        }

        var competingSites = Drivers(dumps).Count(g => g.Any(x => x.Driver.DirectFault)) > 1;
        foreach (var score in scores.Values)
            score.Score = score.DriverWeight >= 80 && !competingSites
                ? score.DriverWeight : Math.Min(49, Math.Max(score.Score, score.DriverWeight));
        return scores;
    }

    private static RootCauseCandidate BuildCandidate(RootCauseCategory category, CategoryScore score)
    {
        var title = category switch
        {
            RootCauseCategory.GraphicsDriver => "Ekran kartı sürücüsü",
            RootCauseCategory.KernelDriverConflict => "Çekirdek sürücüsü / olası etkileşim",
            RootCauseCategory.MemoryInstability => "Bellek bozulması / erişim ihlali",
            RootCauseCategory.CpuInstability => "CPU / BIOS / voltaj kararliligi",
            RootCauseCategory.Storage => "Disk / NVMe / depolama yolu",
            RootCauseCategory.Hardware => "Donanim kararliligi",
            RootCauseCategory.Power => "Aygıt güç geçişi",
            RootCauseCategory.NetworkDriver => "Ag veya paket filtre surucusu",
            RootCauseCategory.SecurityOrAntiCheatDriver => "Guvenlik / anti-cheat kernel surucusu",
            _ => "Belirlenemeyen kernel bileseni"
        };
        var interpretation = category switch
        {
            RootCauseCategory.GraphicsDriver => score.Rules.Contains("gpu.address.verified")
                ? "Doğrulanmış exception adresi GPU sürücüsü modül aralığında; yazılımsal şüphelidir, kök neden tek başına kanıtlanmaz."
                : "İlgili modül/video kanıtı var; doğrudan çökme konumu yeterli güvenle doğrulanmadı.",
            RootCauseCategory.KernelDriverConflict => "Dump, belleği daha once hangi surucunun bozdugunu her zaman gostermez; kontrollu surucu izolasyonu gerekir.",
            RootCauseCategory.MemoryInstability => "Sürücü hatası ve donanım kararsızlığı ayrılmadı; fiziksel arıza doğrulanmadı.",
            RootCauseCategory.CpuInstability => "CPU, BIOS, voltaj veya overclock kararliligi test edilmelidir.",
            RootCauseCategory.Storage => "Depolama surucusu, firmware, disk veya dosya sistemi yolu birlikte incelenmelidir.",
            RootCauseCategory.Power => "Beklenmeyen kapanma kaydi degil, guc durumu bugcheck parametreleri bu kategoriyi destekliyor.",
            RootCauseCategory.SecurityOrAntiCheatDriver => "Kernel guvenlik surucusu stack'te aktiftir; dogrudan fault yoksa bu ikincil suphelidir.",
            RootCauseCategory.NetworkDriver => "Ag/filter surucusu dusuk seviyede calisir; dogrulama icin izolasyon gerekir.",
            _ => "Kategori dump ve olay kanitlariyla uyumludur; ek test gerekir."
        };
        return new RootCauseCandidate(
            category,
            score.Driver.Length > 0 ? $"{title}: {score.Driver}" : title,
            score.Score,
            Strength(score.Score),
            string.Join(" ", score.Evidence.Distinct(StringComparer.OrdinalIgnoreCase).Take(4)),
            score.DriverWeight >= 80 ? "Adres bu modülde; önceki bozulma dışlanmadı." : interpretation,
            score.Score >= 80 && category == RootCauseCategory.GraphicsDriver && score.Rules.Contains("gpu.address.verified")
                ? $"{score.Driver} için GPU hız ve voltaj ayarlarını varsayılana alın. Üreticinin kararlı sürümünü ek katmanlar olmadan temiz kurun. Sorun sürerse geri yükleme noktası oluşturup Güvenli Mod'da DDU ile temizliği değerlendirin. Önceki kararlı sürümle sıcaklık, güç ve VRAM kararlılığını karşılaştırın."
                : score.Score >= 80 ? $"lmvm ile {score.Driver} sürümünü doğrulayın; üreticinin kararlı sürümüyle aynı yükü karşılaştırın." : score.DriverWeight > 0
                ? "Sürücü varlığı tek başına müdahale gerektirmez. Çökme adresini ve sembolleri doğrulayın." : Recommendation(category))
        {
            RuleIds = score.Rules.OrderBy(x => x).ToList()
        };
    }

    private static string BuildSummary(IReadOnlyList<DumpAnalysisItem> dumps)
    {
        var lines = new List<string> { $"{dumps.Count} dump dosyasi incelendi." };
        lines.AddRange(dumps.Where(x => !string.IsNullOrWhiteSpace(x.BugCheckCode))
            .GroupBy(x => $"{x.BugCheckCode} {x.BugCheckName}".Trim(), StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(x => x.Count())
            .Select(x => $"{x.Count()} x {x.Key}"));
        lines.AddRange(dumps.Where(x => !string.IsNullOrWhiteSpace(x.ExceptionCode))
            .GroupBy(x => $"{x.ExceptionCode} {x.ExceptionName}".Trim(), StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(x => x.Count())
            .Select(x => $"{x.Count()}/{dumps.Count} dump: {x.Key}."));
        return string.Join(Environment.NewLine, lines);
    }

    private static string BuildCommonPattern(IReadOnlyList<DumpAnalysisItem> dumps, IReadOnlyList<RecurringPattern> patterns)
    {
        var avCount = dumps.Count(x => x.ExceptionCode.Equals("0xC0000005", StringComparison.OrdinalIgnoreCase));
        var processCount = DistinctMeaningful(dumps.Select(x => x.ProcessName)).Count;
        var invalidCount = dumps.Count(x => x.InvalidPointerIndicators.Count > 0);
        var lines = patterns.Where(p => p.Title == "Tekrarlayan imza").Select(p => p.Evidence).ToList();
        if (avCount >= 2) lines.Add($"{avCount}/{dumps.Count} dump ayni 0xC0000005 bellek erisim ihlalini gosteriyor.");
        if (invalidCount > 0) lines.Add($"{invalidCount}/{dumps.Count} dump'ta debugger kanitli gecersiz pointer/adres deseni var.");
        if (processCount >= 2) lines.Add("Cokmeler farkli kullanici islemleri sirasinda olustugu icin tek bir uygulama ortak kok neden olarak zayiftir.");
        if (lines.Count == 0) lines.Add("Dump'larda tek ve baskin bir ortak hata deseni kanitlanamadi; her dump ayri degerlendirilmelidir.");
        else if (avCount >= 2 || invalidCount > 0) lines.Add("Ortak desen kernel seviyesinde surucu veya bellek/pointer kararliligi problemine isaret ediyor.");
        return string.Join(Environment.NewLine, lines);
    }

    private static string BuildDiagnosis(IReadOnlyList<DumpAnalysisItem> dumps, IReadOnlyList<RootCauseCandidate> candidates)
    {
        var sites = Drivers(dumps).Where(g => g.Any(x => x.Driver.DirectFault))
            .Select(g => $"{g.Key} ({g.Count(x => x.Driver.DirectFault)}/{dumps.Count})").ToList();
        var diagnosis = sites.Count == 1 && candidates.Any(c => c.EvidenceScore >= 80)
            ? "En güçlü yazılımsal şüpheli çökme adresini içeren sürücü. Önceden oluşmuş bellek bozulması dışlanmadı. "
            : "Kök neden henüz doğrulanamadı. ";
        if (sites.Count > 0) diagnosis += "Hata adresleri: " + string.Join(", ", sites) + ". ";
        if (sites.Count > 1) diagnosis += "Farklı modüller tek sürücü açıklamasını zayıflatıyor. ";
        if (dumps.Any(d => d.SymbolsIncomplete)) diagnosis += "Eksik semboller güveni azaltıyor. ";
        if (candidates.Count == 0) return diagnosis + "Sıralama için kanıt yetersiz.";
        return diagnosis + "İnceleme önceliği: " + string.Join("; ", candidates.Take(3).Select(c => c.Title)) +
            ". Puanlar olasılık değildir." +
            (dumps.Any(d => d.ExceptionCode == "0xC0000005") ? " Erişim ihlali tek başına RAM arızasını göstermez." : "");
    }

    private static IReadOnlyList<string> BuildTroubleshootingSteps(IReadOnlyList<RootCauseCandidate> candidates, IReadOnlyList<DumpAnalysisItem> dumps)
    {
        var steps = new List<string>();
        if (dumps.Any(d => d.SymbolsIncomplete) || candidates.Count == 0)
            steps.Add("Eşleşen sembollerle !analyze -v çıktısını yenileyin; hata adresini lm modül sınırları ve k yığınıyla karşılaştırın.");
        foreach (var c in candidates)
            steps.Add($"{c.Title}: {c.Recommendation}");
        steps.Add("Her seferinde tek değişiklik yapın. Aynı yük ve sürede tekrar sayısını, yeni dökümlerde hata modülü ve FAILURE_BUCKET_ID değerini karşılaştırın.");
        return steps;
    }

    private static string Recommendation(RootCauseCategory category) => category switch
    {
        RootCauseCategory.GraphicsDriver => "Video zaman aşımı ve Display kayıtlarını karşılaştırın; GPU sıcaklığını kontrol edin.",
        RootCauseCategory.MemoryInstability => "Bellek testiyle bağımsız hata arayın; temiz sonuç sürücü kaynaklı bozulmayı dışlamaz.",
        RootCauseCategory.CpuInstability => "Watchdog bağlamını, işlemci sıcaklığını ve WHEA kayıtlarını karşılaştırın.",
        RootCauseCategory.Hardware => "WHEA kayıtlarında hata kaynağını ayırın; 0x124 için !errrec ile ikinci parametredeki kaydı inceleyin.",
        RootCauseCategory.Storage => "Disk sağlık verileri ile 129/153 olaylarını aynı aygıt için karşılaştırın.",
        RootCauseCategory.Power => "Bekleyen güç isteğini ve aygıtı belirleyin; 0x9F Arg1=3 ise !irp ile Arg4 değerini inceleyin.",
        _ => "Yığın sırasını ve modül sürümlerini karşılaştırın; birlikte görünmek çatışma kanıtı değildir."
    };

    private static string Strength(int score) => score switch
    {
        >= 80 => "Cok guclu",
        >= 65 => "Guclu",
        >= 50 => "Orta-Guclu",
        >= 35 => "Orta",
        _ => "Zayif"
    };

    private static void Add(IDictionary<RootCauseCategory, CategoryScore> scores, RootCauseCategory category, int amount, string evidence, string? ruleId = null)
    {
        // Repetition of the same rule is one evidence source, not an independent vote.
        ruleId ??= $"{category}.evidence-{amount}";
        if (!scores[category].Rules.Add(ruleId)) return;
        scores[category].Score += amount;
        scores[category].Evidence.Add(evidence);
    }

    private static List<string> DistinctMeaningful(IEnumerable<string> values) => values
        .Where(x => !string.IsNullOrWhiteSpace(x) && !x.Equals("Bilinmiyor", StringComparison.OrdinalIgnoreCase))
        .Distinct(StringComparer.OrdinalIgnoreCase)
        .ToList();

    private static bool IsDisplay(string provider) =>
        provider.Contains("display", StringComparison.OrdinalIgnoreCase) ||
        provider.Contains("nvlddmkm", StringComparison.OrdinalIgnoreCase) ||
        provider.Contains("amdkmd", StringComparison.OrdinalIgnoreCase) ||
        provider.Contains("igfx", StringComparison.OrdinalIgnoreCase);

    private static bool IsStorage(string provider) =>
        provider.Contains("disk", StringComparison.OrdinalIgnoreCase) ||
        provider.Contains("ntfs", StringComparison.OrdinalIgnoreCase) ||
        provider.Contains("stor", StringComparison.OrdinalIgnoreCase) ||
        provider.Contains("nvme", StringComparison.OrdinalIgnoreCase);

    private sealed class CategoryScore
    {
        public int DriverWeight { get; set; }
        public string Driver { get; set; } = "";
        public int Score { get; set; }
        public List<string> Evidence { get; } = [];
        public HashSet<string> Rules { get; } = new(StringComparer.Ordinal);
    }
}
