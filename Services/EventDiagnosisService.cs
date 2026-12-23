using ItchyWindowsTroubleshooter.Models;

namespace ItchyWindowsTroubleshooter.Services;

public static class EventDiagnosisService
{
    private sealed record Rule(string Provider, int Id, string Component, string Title,
        string Cause, string Advice, string Role = "Izleme Bulgusu", Severity Level = Severity.Warning,
        string Log = "System");

    private static readonly Rule[] Rules =
    [
        new("Microsoft-Windows-Kernel-Power", 86, "Termal koruma", "Kritik sıcaklık nedeniyle kapanma",
            "Windows kritik bir ısıl kapanma bildirdi. Kayıt tek başına hangi parçanın aşırı ısındığını göstermez.",
            "Yükü durdurun. Soğuduktan sonra kayıttaki ACPI bölgesini, hava girişlerini ve fanları kontrol ettirin. Tekrarlarsa cihazı kullanmadan servise başvurun.",
            "Dogrudan Ariza", Severity.Critical),
        new("Microsoft-Windows-MemoryDiagnostics-Results", 1202, "Bellek alt sistemi", "Bellek testi donanım hatası bildirdi",
            "Windows Bellek Tanılama hata saptadı. Bu sonuç tek başına belirli bir RAM modülünü ayırmaz.",
            "Verileri yedekleyin. Standart bellek ayarlarında genişletilmiş testi yineleyin; hata sürerse modülleri ve yuvaları ayrı ayrı test ettirin.",
            "Dogrudan Ariza", Severity.Critical),
        new("Microsoft-Windows-Resource-Exhaustion-Detector", 2004, "Sanal bellek", "Sanal bellek sınırına yaklaşıldı",
            "Windows düşük sanal bellek bildirdi. Yüksek bellek taahhüdü fiziksel RAM arızası veya bellek sızıntısı kanıtı değildir.",
            "Kayıtta listelenen süreçlerin taahhüt boyutunu ve Görev Yöneticisi'ndeki ayrılan bellek sınırını izleyin. Disk boşluğunu ve sistem yönetimli disk belleği ayarını kontrol edip aynı yükte tekrar ölçün.",
            "Kok Neden Adayi"),
        new("Microsoft-Windows-Kernel-Boot", 29, "Hızlı başlatma", "Hızlı başlatma başarısız oldu",
            "Windows hızlı başlatma sırasında hata bildirdi. Durum kodu incelenmeden sürücü veya dosya bozulması sonucuna varılamaz.",
            "Kayıttaki durum kodunu not edin. Yeniden başlatma ile kapatıp açmayı karşılaştırın; hızlı başlatmayı geçici olarak kapatarak tekrar sınayın.",
            "Yapilandirma"),
        new("EventLog", 6008, "Kapanış", "Önceki kapanış beklenmedikti",
            "Windows normal kapanış kaydetmedi. Bu olay güç kesintisini, kilitlenmeyi ve mavi ekranı ayırt etmez.",
            "Kayıt oluşturma saati yerine iletideki kapanış saatini kullanın. Öncesindeki hataları, BugCheck kaydını ve varsa dökümü karşılaştırın.",
            "Sonuc Olayi", Severity.Info),
        new("volsnap", 25, "Gölge kopyalar", "Gölge kopyalar silindi",
            "Gölge kopya alanı zamanında büyüyemedi. Bu tek başına diskin dolu olduğunu göstermez.",
            "İlgili birimin boş alanını ve yedekleme sırasındaki disk yükünü kontrol edin. Daha düşük yükte yedek alıp geri yüklenebilirliğini doğrulayın."),
        new("volsnap", 36, "Gölge kopyalar", "Gölge kopya alan sınırı aşılıyor",
            "Ayrılan alan kullanıcı tanımlı sınırın ötesine büyüyemediği için gölge kopyalar iptal edildi.",
            "İlgili birimde gölge kopya kotasını boş alanla karşılaştırın. Kotayı gözden geçirdikten sonra yeni yedeği doğrulayın.",
            "Yapilandirma"),
        new("Microsoft-Windows-DNS-Client", 1014, "DNS", "Ad çözümleme zaman aşımı",
            "Kayıttaki sorguya yapılandırılmış DNS sunucularından zamanında yanıt gelmedi. Bu genel ağ kesintisi kanıtı değildir.",
            "Aynı adı ve bilinen çalışan bir adı Resolve-DnsName ile karşılaştırın. VPN bağlantısı ve etkin bağdaştırıcının DNS ayarlarını kontrol edin."),
        new("Tcpip", 4227, "TCP/IP", "Giden TCP bağlantısı kurulamadı",
            "Seçilen yerel uç aynı hedef için kısa süre önce kullanılmıştı. Tüm bağlantı noktalarının tükendiği kesin değildir.",
            "Get-NetTCPConnection ile hedef başına TIME_WAIT yoğunluğunu kontrol edin. Sık bağlantı açan uygulamada bağlantı havuzunu inceleyin."),
        new("Tcpip", 4231, "TCP/IP", "Geçici TCP bağlantı noktaları tükendi",
            "Genel havuzdaki geçici TCP bağlantı noktalarının tamamı kullanımdayken yeni bir istek karşılanamadı.",
            "Get-NetTCPConnection sonuçlarını OwningProcess alanına göre gruplayın. Bağlantıları kapatmayan süreçleri araştırıp aynı yükte boş port kaldığını doğrulayın."),
        new("Microsoft-Windows-NDIS", 10400, "Ağ bağdaştırıcısı", "Ağ bağdaştırıcısı sıfırlaması başladı",
            "NDIS bağdaştırıcı sıfırlaması başlattı. Kısa bağlantı kesintisi olabilir; kalıcı donanım arızası doğrulanmış değildir.",
            "İletideki bağdaştırıcıyı ve sıfırlama gerekçesini kontrol edin. Tekrarlarsa üretici sürümünü kurulu sürücüyle karşılaştırıp aynı ağ yükünde sınayın."),
        new("Microsoft-Windows-User Profiles Service", 1511, "Kullanıcı profili", "Geçici profille oturum açıldı",
            "Windows yerel profili bulamadığı için geçici profil kullandı. Oturumdaki değişiklikler kaybolabilir.",
            "Oturumu kapatmadan önce yeni dosyaları profil dışında yedekleyin. Profil klasörü erişimini ve disk boşluğunu kontrol edin; sonraki oturumda profil yolunu doğrulayın.",
            "Yapilandirma", Log: "Application")
    ];

    public static IReadOnlyList<Finding> Analyze(IReadOnlyList<EventRecordItem> events)
    {
        var findings = new List<Finding>();
        foreach (var rule in Rules)
        {
            var matches = events.Where(e => e.Id == rule.Id &&
                string.Equals(e.Provider, rule.Provider, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(e.LogName, rule.Log, StringComparison.OrdinalIgnoreCase)).ToList();
            if (matches.Count == 0) continue;

            var latest = matches.MaxBy(e => e.TimeCreated) ?? matches[0];
            var time = latest.TimeCreated?.ToString("dd.MM.yyyy HH:mm:ss") ?? "zaman bilinmiyor";
            var message = (latest.Message ?? "").Replace('\r', ' ').Replace('\n', ' ').Trim();
            if (message.Length > 500) message = message[..500] + "...";
            findings.Add(new Finding(rule.Level, rule.Title, rule.Cause,
                $"{rule.Log} / {rule.Provider} / Event {rule.Id}: {matches.Count} kayıt. Son kayıt: {time}. {message}".TrimEnd(),
                rule.Advice)
            {
                Component = rule.Component,
                Role = rule.Role,
                LatestOccurrence = latest.TimeCreated,
                OccurrenceCount = matches.Count,
                ConfidenceScore = rule.Role switch
                {
                    "Dogrudan Ariza" => 90,
                    "Sonuc Olayi" => 45,
                    _ => 70
                },
                CrashRelation = "Bu kayıt tek başına mavi ekran nedenini doğrulamaz.",
                SearchKey = $"{rule.Provider} {rule.Id}"
            });
        }
        return findings;
    }
}
