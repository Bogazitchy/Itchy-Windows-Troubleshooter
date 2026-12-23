<div align="center">

<img src="Assets/itchy-logo.png" width="240" alt="ITCHY Windows Troubleshooter logosu" />

# ITCHY Windows Troubleshooter

**Windows 10/11 için yerel sistem teşhisi, karşılaştırmalı mavi ekran analizi ve teknisyen raporları.**

[![Release](https://img.shields.io/github/v/release/Bogazitchy/Itchy-Windows-Troubleshooter?style=for-the-badge&color=238636)](https://github.com/Bogazitchy/Itchy-Windows-Troubleshooter/releases/latest)
![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?style=for-the-badge)
![.NET](https://img.shields.io/badge/.NET-8-512BD4?style=for-the-badge)
[![Downloads](https://img.shields.io/github/downloads/Bogazitchy/Itchy-Windows-Troubleshooter/total?style=for-the-badge)](https://github.com/Bogazitchy/Itchy-Windows-Troubleshooter/releases)

[**v1.5.0 EXE indir**](https://github.com/Bogazitchy/Itchy-Windows-Troubleshooter/releases/download/v1.5.0/ITCHY-Windows-Troubleshooter-v1.5.0-win-x64.exe) · [Sürüm notları](docs/releases/v1.5.0.md) · [Hata bildir](https://github.com/Bogazitchy/Itchy-Windows-Troubleshooter/issues)

</div>

---

## Önce Kanıt, Sonra Teşhis

ITCHY yalnızca bir stop code veya sürücü adı göstermez. Dump'ları karşılaştırır, olay kayıtlarını inceler ve bulguları **kanıt, teknik yorum ve şüpheli kaynak** olarak ayırır. Sonuçlar tamamen yerel, deterministik kurallarla üretilir; haricî AI API'si veya API anahtarı gerekmez.

> Bir sürücünün stack'te bulunması suçlu olduğunu kanıtlamaz. `ntoskrnl.exe`, aktif kullanıcı uygulaması ve Kernel-Power 41 tek başına kök neden sayılmaz.

## v1.5.0 ile ilk tarama

1. **Kapsamlı tarama** ile son 30 günün kayıtlarını, diskleri, hizmetleri, ağı ve mavi ekran dosyalarını inceleyin.
2. Sistem dosyalarını da denetlemek için uygulamayı yönetici olarak açıp taramadan önce **DISM ve SFC ile derin kontrol** seçeneğini işaretleyin. Bu adım onarım başlatmaz.
3. **Bulgular ve çözüm adımları** bölümünde bileşen veya hata kodu arayın. **Kanıtı göster** ile kaynağı inceleyin. Uygun bulgularda ilgili aracı doğrudan açabilirsiniz.
4. Onarım yaptıysanız işlem sonucunu kontrol edin ve güncel bulgular için yeniden tarayın. Teknisyenle paylaşmak için **Raporu dışa aktar** seçeneğini kullanın.

![v1.5.0 ana panelinde örnek SFC bulgusu ve onarım seçeneği](docs/images/dashboard-v1.5.0.png)

*Örnek test verisi. Kanıt puanı, arızanın gerçekleşme olasılığı değildir.*

### Dump boş veya bozuksa

ITCHY, Windows sistem günlüğündeki BugCheck 1001 kaydından durdurma kodunu okumayı dener. Örneğin `0x3B` kaydı, hata türünü belirlemeye yardımcı olur ancak hangi sürücünün sorumlu olduğunu göstermez. Okunamayan dosya tek başına mavi ekran kanıtı sayılmaz.

## Teşhis ve güvenlik

| Alan | İyileştirme |
|---|---|
| Doğrudan kanıt | Exception adresi dump içindeki modül aralığıyla eşleştirilir; MODULE/IMAGE/SYMBOL adları bu kanıtın yerine geçmez. |
| Assembly ve pointer | Gerçek exception adresindeki komut seçilir. Komut çevresi ayrı tutulur; desteklenmeyen adresleme ifadeleri tahmin edilmez. |
| Korelasyon | Aynı zayıf kural tekrarlarla puan biriktirmez. DDU önerisi doğrulanmış GPU adresi ve yeterli sembol verisi gerektirir. |
| Haricî vaka | Müşteri dump'ları bu bilgisayarın olayları ve sürücü sürümleriyle karıştırılmaz. İsteğe bağlı EVTX/JSON vaka envanteri eklenebilir. |
| Eksik veri | Erişilemeyen kayıt, kısmi ölçüm ve yorumlanamayan DISM yanıtı sağlıklı sonuç sayılmaz. |
| Güvenli işlem | Tanılama iptalinde süreç çıkışı beklenir. Kesilmemesi gereken onarımlar tamamlanana kadar arayüz meşgul kalır. |
| Onarım doğrulaması | Update adımları, servis durumu ve yeni geri yükleme noktası kimliği kontrol edilir; kısmi başarı ayrı gösterilir. |
| Kullanılabilirlik | Hızlı/kapsamlı tarama, daraltılabilir işlem ayrıntıları, tek dışa aktarma düğmesi ve küçük pencere düzeni. |

**v1.5.0 için 87 otomatik test:** parser, korelasyon, süreç iptali, eşzamanlı çıktı, başarısız onarım, eksik veri ve WPF yerleşimi.

## Üç İnceleme Yolu

| İşlem | Kapsam |
|---|---|
| Hızlı tarama | Son 7 günlük olaylar, güvenilirlik, kaynak ve envanter. DISM/derin sağlık ve dump incelemesi atlanır. |
| Kapsamlı tarama | Son 30 günlük olaylar, güvenilirlik, cihazlar, kaynaklar, sağlık denetimleri ve yerel dump analizi. |
| Haricî dump | Seçilen dosyalar ayrı vaka olarak incelenir. Yerel olay ve sürücü metadata'sı kullanılmaz. |

Sistem bilgileri açılışta yüklenir. BIOS, GPU/chipset sürücü bilgileri listelenir; desteklenen CPU/GPU sıcaklıkları dakikada bir yenilenir. Metinler ve tablolar sağ tıkla kopyalanabilir.

## Mavi Ekran Motoru

```mermaid
flowchart LR
    A["Yerel veya haricî dump"] --> B["WinDbg ve bütünlük denetimi"]
    B --> C["Exception / context / stack"]
    C --> D["Kaynağı korunmuş kanıtlar"]
    D --> E["Dump'lar arası korelasyon"]
    F["Aynı vakaya ait olaylar"] --> E
    E --> G["Şüpheliler ve işlem sırası"]
    G --> H["WPF görünümü + HTML/TXT"]
```

- BugCheck parametreleri stop code semantiğine göre yorumlanır.
- Uygun 0x3B/0x7E kayıtlarında context, register ve disassembly ikinci geçişte incelenir.
- Exception, erişim türü/adresi, faulting modül, stack sürücüleri ve farklı process'lerdeki desenler karşılaştırılır.
- Olaylar yalnız doğrulanabilen çökme zamanının ±20 dakika çevresinde eşleştirilir. Dosya değiştirilme zamanı çökme zamanı değildir.
- Eksik semboller kanıt gücünü düşürür. Puanlar bilimsel olasılık veya arıza garantisi değildir.
- Ham WinDbg çıktısı teknik ayrıntılarda korunur; kullanıcı önce kısa teşhisi görür.

## Haricî Vaka ve Raporlar

**Haricî dump seç** ile başlayın. Üç noktalı vaka araçları menüsünden müşteriye ait EVTX veya JSON sürücü envanteri eklenebilir. Yeni dump seçimi önceki vaka eklerini temizler.

HTML rapor sekmeli, aranabilir ve yazdırılabilirdir. Genel teşhis, ortak desenler, şüpheliler, işlem sırası, dump karşılaştırması ve ham kanıtlar ayrı katmanlarda sunulur. TXT raporu da birlikte oluşturulur.

Haricî vaka raporuna analiz bilgisayarının envanteri, onarım geçmişi ve canlı günlüğü eklenmez. JSON envanter şeması ve sınırlar: [Teşhis güvenilirliği](docs/diagnostic-safety.md).

## Kontrollü Onarım

| Araç | Kontrol |
|---|---|
| SFC ve DISM | Onarım sonrasında sırasıyla `/verifyonly` ve `/ScanHealth` ile sonuç denetlenir. Doğrulama çıktısı rapora eklenir. |
| CHKDSK | Hedef birim seçimi; /scan, /f ve /r ayrımı; yerel NTFS doğrulaması ve zamanlama dönüş kodu. |
| Windows Update | Kritik adımlarda hata kontrolü, klasör değişimi doğrulaması, önceki servis durumlarını geri getirme girişimi. |
| Ağ sıfırlama | Önce IP/DNS/adres/rota JSON yedeği; uzak bağlantının kesilebileceği uyarısı. |
| TEMP temizliği | Önizleme onayı; 7 günden eski kök dosyalar; değişmiş/kilitli dosyalar ayrı sayılır. Alt klasörler silinmez. |
| Geri yükleme noktası | Oluşturma öncesi/sonrası yeni SequenceNumber doğrulaması. |

Sonuçlar **başarılı / kısmen başarılı / başarısız / yeniden başlatma gerekli / doğrulanamadı** olarak ayrılır. Yalnız komutun çıkış kodunun sıfır olması, istenen değişikliğin gerçekleştiği anlamına gelmez.

## İndir ve Çalıştır

1. [v1.5.0 release](https://github.com/Bogazitchy/Itchy-Windows-Troubleshooter/releases/tag/v1.5.0) sayfasından `ITCHY-Windows-Troubleshooter-v1.5.0-win-x64.exe` dosyasını indirin.
2. EXE'yi çalıştırın. Self-contained Windows x64 paketi ayrı .NET kurulumu gerektirmez.
3. Korunan dump'lar ve sistem onarımı için yönetici izni gerekebilir.
4. WinDbg gerekli olduğunda mavi ekran sekmesinin vaka araçları menüsündeki kurulum seçeneğini kullanın.

Release'teki `SHA256SUMS.txt` ile indirdiğiniz dosyanın bütünlüğünü kontrol edebilirsiniz:

```powershell
Get-FileHash .\ITCHY-Windows-Troubleshooter-v1.5.0-win-x64.exe -Algorithm SHA256
```

Kod imzası bulunmadığında SmartScreen uyarısı görülebilir. Dosyayı yalnız bu deponun release sayfasından edinin; hash kontrolü dijital imzanın yerine geçmez.

## Gizlilik ve Sınırlar

Dump'lar otomatik yüklenmez. Analiz için haricî AI kullanılmaz; Microsoft sembol sunucusu sembol indirmek için kullanılabilir. WinDbg kurulumu ve kullanıcı onaylı onarım araçları ayrıca internet gerektirebilir.

Raporlar dosya yolları, uygulama adları ve sistem bilgileri içerebilir; herkese açık paylaşmadan önce gözden geçirin. Gerçek müşteri dump'ları, farklı Windows dilleri ve fiziksel yüksek DPI cihazlarda ek doğrulama gereklidir. Hiçbir teşhis “RAM kesin bozuk” garantisi vermez.

## Geliştirme

Windows 10/11 ve .NET 8 SDK gereklidir.

```powershell
dotnet restore
dotnet build -c Release
dotnet test Tests\ItchyWindowsTroubleshooter.Tests.csproj -c Release
dotnet publish -p:PublishProfile=ReleaseWinX64
```

Tek dosyalık çıktı: `bin\Release\single-file\ITCHY Windows Troubleshooter.exe`.

| Konum | Sorumluluk |
|---|---|
| `Core/` | WPF bağımsız .NET 8 analiz çekirdeği |
| `Models/` | Kanıt, vaka, sonuç ve rapor modelleri |
| `Services/AdvancedDumpAnalysisService.cs` | WinDbg orkestrasyonu |
| `Services/WinDbgOutputParser.cs` | Debugger alanları, register ve assembly |
| `Services/DumpCorrelationService.cs` | Kural tabanlı karşılaştırmalı teşhis |
| `Services/EventCollectionService.cs` | Olay toplama ve sorgu kapsamı |
| `Services/EventDiagnosisService.cs` | Olay kayıtlarından bulgu üretimi |
| `Services/ExtendedWindowsChecks.cs` | Ağ ve isteğe bağlı bütünlük kontrolleri |
| `Services/CommandRunner.cs` | Süreç yaşam döngüsü ve iptal politikası |
| `Services/ReportService.cs` | HTML/TXT raporları |
| `Tests/` | Otomatik doğrulama senaryoları |

[Değişiklik geçmişi](CHANGELOG.md) · [Teknik güvenlik notları](docs/diagnostic-safety.md)
