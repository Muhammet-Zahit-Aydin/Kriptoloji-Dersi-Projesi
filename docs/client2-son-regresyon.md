# Client-2 son regresyon sonuçları

14 Aralık 2026 tarihinde `de0fd4d` kaynakları boş bir dizine çıkarıldı, ECDH uçtan uca testindeki ACK düzeltmesi uygulandı ve tüm Java dosyaları OpenJDK 25.0.2 ile yeniden derlendi. Uygulama ve test sınıfları `javac --release 25 -encoding UTF-8` ile derlendi. Testler tek Windows 11 bilgisayarında çalıştırıldı.

## Aktarım matrisi

`tests.TransferMatrixIntegrationTest`, gerçek sunucuyu ve `Client2Connection` sınıfını Client-1 protokol eşiyle birlikte çalıştırdı. 1, Client-1'i, 2 ise Client-2'yi gösterir.

| Bağlantı modu | Metin 1 → 2 | Metin 2 → 1 | PDF 1 → 2 | PDF 2 → 1 |
|---|---|---|---|---|
| Güvensiz Mod | PASS | PASS | PASS | PASS |
| RSA-2048 | PASS | PASS | PASS | PASS |
| DH-2048 | PASS | PASS | PASS | PASS |
| ECDH-P256 | PASS | PASS | PASS | PASS |
| ML-KEM-768 | PASS | PASS | PASS | PASS |

20 aktarımın tamamı geçti. Metin içeriği özgün metinle karşılaştırıldı. Her iki yönde alıcı ve sunucudaki PDF kopyaları kaynakla byte düzeyinde doğrulandı. Güvenli modlarda oturum zarfı ve 128 bit oturum anahtarı kontrol edildi. Değiştirilen ML-KEM kapsülüyle oturum açma reddedildi.

## Geçen test sınıfları

| Kapsam | Sınıflar | Sonuç |
|---|---|---|
| Bağlantı, oda yalıtımı, iki yönlü aktarım | `Client2ConnectionTest`, `TransferMatrixIntegrationTest`, `RoomRoutingIntegrationTest`, `InsecureTextIntegrationTest`, `EcdhEndToEndTransferTest` | 5/5 |
| Anahtar değişimi | `DhSessionHandshakeTest`, `EcdhKeyExchangeTest`, `EcdhLocalTest`, `MlKemKeyExchangeTest`, `MlKemLocalTest` | 5/5 |
| AES ve ölçüm | `AesIvNonceTest`, `ManualAes128Test`, `ManualAesComparisonTest`, `KeyExchangeMeasurementTest` | 4/4 |

ECDH uçtan uca testinin ilk koşusu, Client-1'in gönderdiği PDF için sunucunun döndürdüğü onay paketi okunmadan ters yönde dosya beklediği için başarısız oldu. Test şimdi ilk PDF'nin ACK paketini doğruluyor ve ardından diğer yöndeki parçalara geçiyor. Düzeltmeden sonra 14 sınıfın tamamı yeniden çalıştırıldı ve geçti.

## Ölçüm ve paket kanıtları

- [Ölçüm seti](measurements/2026-12-08-local/README.md): 40 ham ölçüm ve 4 ortalama. Özgün CSV'lerden yeniden üretilen `raw.csv`, `averages.csv` ve `averages.md` dosyalarının SHA-256 özetleri depodaki dosyalarla eşleşti.
- [İstemci Wireshark analizi](wireshark/istemci-analizi.md): TShark ile beş kayıt yeniden açıldı. Güvensiz akışta iki açık metin işareti, dört güvenli akışta `KRIPTO1S:` zarfları gözlendi. Analiz, paket dosyaları ve yöntem bazında tam ekran görüntüleri bu sayfada bağlıdır.
- [Teknik rapor](guvenli-haberlesme-teknik-rapor.pdf): ölçüm tablosu, ekran görüntüsü kırpımları, son aktarım matrisi, katkılar, kaynakça ve paket kayıt dizini.

14 Aralık regresyonu tek fiziksel bilgisayarda temiz kaynak kopyası üzerinden çalıştırıldı. 15 Aralık’ta Client-1 ayrı bir fiziksel bilgisayarda kullanılarak beş modda iki yönlü aktarım doğrulandı ve her iki Wi-Fi arayüzünde paket kaydı alındı. [İki bilgisayarlı LAN analizi](wireshark/lan-analizi.md)

## Final teslim özeti

10 sayfalık teknik rapor, README, manuel AES karşılaştırması, 40 ham ölçüm, dört yöntem ortalaması, beş istemci yakalaması ve her yakalamanın tam Wireshark ekran görüntüsü kontrolden geçti. Raporun son iki sayfası demo sırasını, katkıların commit özetini, kaynakçayı ve `.pcapng` dosya yollarını içerir.

Sürüm adı `v1.0-final` olarak planlandı. Teknik raporu ve son test düzeltmesini içeren commit final sürümün hedefidir. Grup formu, öğretmenin repo erişimi ve her üyenin bireysel provası ekip tarafından doğrulanacak teslim maddeleridir.
