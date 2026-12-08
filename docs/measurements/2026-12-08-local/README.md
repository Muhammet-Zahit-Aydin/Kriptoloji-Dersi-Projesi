# Anahtar değişimi performans sonuçları

8 Aralık 2026 tarihinde projenin gerçek sunucu ve ölçüm istemcisi kullanılarak
RSA-2048, DH-2048, ECDH-P256 ve ML-KEM-768 için 10'ar başarılı oturum ölçüldü.
Her yöntemden önceki 3 ısınma denemesi ortalamalara alınmadı. Toplam 40 ölçüm
ve 12 ısınmanın özgün kayıtları bu dizinde saklanır.

## Deney koşulları

| Özellik | Değer |
|---|---|
| Ölçülen uygulama sürümü | `3d379f9` - Sunucu hata yönetimi tamamlandı |
| Tarih ve saat | 2026-12-08, 23:02:39-23:02:41 (Europe/Istanbul); özgün CSV zamanları UTC |
| İşletim sistemi | Windows 11, Java bildirimi `Windows 11 10.0 amd64` |
| İşlemci | Intel Core i7-13620H, 10 fiziksel çekirdek / 16 mantıksal işlemci |
| OS'nin bildirdiği fiziksel RAM | 33.965.936.640 byte, yaklaşık 31,63 GiB |
| Güç planı | Performance; ölçüm öncesi ve sonrası sorgulandı, değiştirilmedi |
| Java | OpenJDK `25.0.2+10-69`, iki süreçte aynı taşınabilir JDK |
| Sağlayıcılar | RSA: SunRsaSign 25; DH/ML-KEM: SunJCE 25; EC: SunEC 25; tüm sağlayıcı listesi CSV'de |
| Topoloji | Aynı fiziksel bilgisayarda ayrı sunucu ve istemci JVM'leri, `127.0.0.1:51000` loopback |
| Oda ve istemci | `Olcum-e5e3012b-1f7`, `Client2` |
| Sıra | DH, RSA, ECDH, ML-KEM; her yöntemde 3 ısınma ardından 10 ölçüm, paralel ölçüm yok |
| Arka plan yükü | Denetlenmedi; bilgisayardaki diğer uygulamaların kapalı olduğu varsayılmadı |

Sunucu portu geçici bir başlatıcıyla seçildi; el sıkışmaları doğrudan mevcut
`server.Server.serve` ve `client2.KeyExchangeMeasurement` kodunu çalıştırdı.
İşlem sonunda yalnızca bu deney için başlatılan sunucu kapatıldı. Uygulama veya
kriptografi kodunda bu görev için değişiklik yapılmadı.

## Ortalama tablosu

Her hücre ilgili yöntemin `raw.csv` dosyasındaki 10 değerinin aritmetik
ortalamasıdır. Hesaplar tam değerlerle yapıldı; gösterim 6 ondalığa yuvarlandı.

| Yöntem | n | İstemci anahtar üretimi (ms) | Sunucu anahtar üretimi (ms) | İstemci el sıkışma (ms) | Sunucu el sıkışma (ms) | Ağ toplamı (byte) |
|---|---:|---:|---:|---:|---:|---:|
| RSA-2048 | 10 | 0.000000 | 85.019840 | 87.789170 | 87.706340 | 1042.000000 |
| DH-2048 | 10 | 1.586070 | 1.527250 | 17.608750 | 17.478430 | 1662.000000 |
| ECDH-P256 | 10 | 0.320610 | 0.348850 | 4.210740 | 4.118760 | 416.000000 |
| ML-KEM-768 | 10 | 0.000000 | 0.486010 | 4.108940 | 4.018170 | 3332.000000 |

RSA ve ML-KEM'deki istemci anahtar üretimi sıfırı geçerli bir değerdir: bu
yöntemlerde asimetrik anahtar çifti sunucuda üretilir. RSA istemcisinin AES anahtarı
üretimi ve ML-KEM istemcisinin kapsüllemesi el sıkışma süresine dahildir.

## Sonuçların yorumu

Bu çalıştırmada RSA'nın istemciden gözlenen ortalama oturum kurma süresi
87,789170 ms ile en yüksektir. Sunucudaki RSA anahtar çifti üretimi ortalama
85,019840 ms sürdüğünden bu çalıştırmanın maliyetinde üretim belirgindir.
RSA el sıkışmalarının 45,893600-171,160500 ms aralığı, tek bir ortalamanın
denemeler arasındaki değişkenliği göstermediğini de ortaya koyar.

DH'nin ortalama el sıkışması 17,608750 ms, ECDH'ninki 4,210740 ms oldu.
ECDH'nin 416 byte ile en küçük toplam akışa sahip olduğu görüldü. ML-KEM ise
4,108940 ms ortalamaya karşılık 3332 byte ile en büyük akışı üretti. Bunlar
uygulamanın kodlanmış seçim, anahtar/kapsül, doğrulama ve ACK trafiğidir;
yalnızca ham açık anahtar veya kapsül boyutları değildir.

ECDH ve ML-KEM ortalamaları arasında yalnızca 0,101800 ms fark var. İstemci
el sıkışma aralıkları sırasıyla 3,293900-8,596500 ms ve 3,217000-5,278700 ms
olduğundan bu 10'ar deneme kalıcı bir hız üstünlüğünü kanıtlamaz. Yerel işletim
sistemi zamanlaması, JIT ve arka plan yükü sonuca etki edebilir. Ayrıca algoritma
parametrelerinin güvenlik düzeyleri birebir eşit değildir; tablo bir güvenlik
sıralaması olarak okunmamalıdır.

`server.log` içinde 9 `YENİDEN_BAĞLANTI` kaydı vardır. Ölçüm istemcisi her
denemede aynı `Client2` kimliğiyle yeni bağlantı açtığından, önceki oturumun
temizliği henüz bitmemişse mevcut sunucu onu kapatır. Bu uygulama davranışı
ölçülen el sıkışma süresine dahildir. Bu kayıtlar nedeniyle deneme çıkarılmadı;
40 başarılı ölçümün tamamı kullanıldı.

## Ölçümün sınırları

- `keygen_ms`, ilgili taraftaki asimetrik anahtar üretim yordamının süresidir;
  sağlayıcının bulunması/başlatılması dahildir, anahtar kodlama ve ağ beklemesi
  dahil değildir. DH/ECDH iki tarafta, RSA/ML-KEM sunucuda ölçülür.
- İstemci el sıkışması yöntem/oda seçimi gönderilmeden önce başlar, başarılı
  ACK okunduktan sonra biter. Sunucu süresi seçim okunmadan önce başlar ve
  ACK flush edildikten sonra biter. Bu iki süre örtüşür, toplanmaz.
- Anahtar üretimi el sıkışmanın içinde yer alır; iki süre tekrar toplanmaz.
  TCP kurulumu, ObjectStream başlıkları ve CSV yazımı zaman ölçümünün dışındadır.
- `network_bytes`, istemcinin gönderdiği ve aldığı TCP uygulama akışı byte'larının
  toplamıdır. UTF/Base64 ve Java çerçevelemesi dahildir. TCP/IP/Ethernet başlıkları,
  TCP ACK paketleri ve yeniden iletimler kapsam dışıdır. Sunucu aynı byte'ları
  gözlediği için sunucu ve istemci toplamları ayrıca toplanmaz.
- Metin/PDF aktarım hızı ölçülmedi. Bu sonuçlar loopback üzerindeki oturum
  kurulumuna aittir; iki fiziksel bilgisayardaki Ethernet/Wi-Fi gecikmesini temsil
  etmez. 3 ısınma tam JIT kararlılığı garantisi değildir; bu küçük örneklem için
  istatistiksel anlamlılık veya genel algoritma üstünlüğü iddiası kurulmadı.
- `hardware.json` içindeki CPU yükü ölçümden sonra alınan tek bir anlık
  değerdir; deney boyunca CPU yükünün sabit olduğunu göstermez.

## Kuantum dayanıklılığı

RSA, sonlu alan DH ve ECDH, yeterince güçlü ve hata düzeltmeli bir kuantum
bilgisayarında Shor algoritmasının hedeflediği çarpanlara ayırma veya ayrık
logaritma problemlerine dayanır; bu nedenle kuantum sonrası anahtar kurma
yöntemleri olarak değerlendirilmez. Bu açıklama bugün pratik bir kırma
gerçekleştirildiği anlamına gelmez.
[ASD, Guidelines for cryptography](https://www.cyber.gov.au/ism/2026-09/guidelines-for-cryptography)

ML-KEM, NIST FIPS 203'te standartlaştırılan, Module Learning with Errors
problemiyle ilişkili bir kapsülleme mekanizmasıdır ve bilinen klasik/kuantum
saldırılara karşı dayanıklılık hedefler. Bu deneydeki ML-KEM-768 seçimi, bu
anahtar kurma mekanizmasını kullanır. Performans ölçümleri kriptografik
dayanıklılığı kanıtlayan bir test değildir.
[NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)

Kurulan oturumun veri şifrelemesi yine AES-128-GCM'dir. Grover algoritmasının
ideal anahtar araması hızlanması, AES'e yönelik değerlendirmeyi Shor'un RSA/DH
etkisinden ayrı ele almayı gerektirir; pratik maliyet ve paralelleştirme sınırları
da önemlidir. ML-KEM-768 kullanımı, tüm uygulamaya otomatik olarak 192 bit
güvenlik veya kimliği doğrulanmış el sıkışma sağlamaz.
[NIST PQC FAQ, AES ve Grover açıklaması](https://csrc.nist.gov/Projects/Post-Quantum-Cryptography/faqs)

## Dosyalar ve yeniden üretim

| Dosya | İçerik |
|---|---|
| `client.csv` | 40 özgün `client / MEASURED` kaydı, ortam ve sağlayıcı bilgileri |
| `client.csv.warmup.csv` | 12 özgün `client / WARMUP` kaydı |
| `server.csv` | 52 özgün `server / UNCLASSIFIED` kaydı |
| `raw.csv` | Yöntem, oda ve bağlantı kimliğiyle eşleşen 40 istemci/sunucu gözlemi |
| `averages.csv`, `averages.md` | Bu 40 satırdan üretilen dört ortalama |
| `client.log`, `server.log` | Özgün çalışma çıktıları; anahtar veya ortak sır içermez |
| `hardware.json`, `manifest.json` | Donanım bilgisi, kaynak sürümü, sayımlar ve dosya SHA-256 özetleri |
| `port.txt` | Bu çalıştırmada kullanılan geçici sunucu portu |

Ortalamaları proje kökünde yeniden üretmek için:

```powershell
& './scripts/Summarize-KeyExchangeMeasurements.ps1' -ClientCsv 'docs/measurements/2026-12-08-local/client.csv' -ServerCsv 'docs/measurements/2026-12-08-local/server.csv' -OutputDirectory 'docs/measurements/2026-12-08-local'
```

Betik her yöntemde tam 10 ölçüm, tekil bağlantılar, sunucu eşleşmesi ve iki yönlü
byte eşitliği ister. Eksik/yinelenen veya ısınma içeren girdiyi başarılı bir tablo
olarak yayımlamaz. Ondalıklar bölgesel ayardan bağımsız noktayla yazılır.
`raw.csv` üretilirken zaman veya byte değeri değiştirilmez.

Yeni deney için kök README'deki sunucu/ölçüm komutlarını yeni dosya yollarıyla,
ısınma sayısı `3` ve ölçüm sayısı `10` olacak şekilde çalıştırın. Sunucu CSV
kaydını açın. Sonra bu betiğe yeni iki dosyayı verin. Donanım/ağ koşullarını
yeniden kaydedin; yeni deneyi bu özgün kayıtlara eklemeyin. Bu klasördeki rapor
8 Aralık çalıştırmasının sabit yorumudur; başka veriler için yorumlar güncellenmelidir.
