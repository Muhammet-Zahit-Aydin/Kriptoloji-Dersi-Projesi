# Client-1 son regresyon testi

## Sonuç — 2026-12-13

Tam proje JDK 25 ile derlendi. README'de listelenen 13 test sınıfının tamamı
başarılı oldu. `tests.TransferMatrixIntegrationTest` içindeki 5 bağlantı kipinin
her biri Client-1 → karşı uç ve karşı uç → Client-1 yönlerinde metin ve PDF
aktarımıyla doğrulandı; toplam 20/20 hücre PASS.

| Bağlantı yöntemi | Client-1 → karşı uç metin | Karşı uç → Client-1 metin | Client-1 → karşı uç PDF | Karşı uç → Client-1 PDF |
|---|---|---|---|---|
| Güvensiz Mod | PASS | PASS | PASS | PASS |
| DH-2048 | PASS | PASS | PASS | PASS |
| RSA-2048 | PASS | PASS | PASS | PASS |
| ECDH-P256 | PASS | PASS | PASS | PASS |
| ML-KEM-768 | PASS | PASS | PASS | PASS |

Her matris PDF'si 77.117 byte idi. Kaynak, sunucu ve alıcı dosyalarının
boyutları, byte içerikleri ve SHA-256 özetleri eşleşti. Ayrıca değiştirilmiş
ML-KEM kapsülü reddedildi. Ayrı sunucu entegrasyon testinde 60.604 byte PDF'ler
ve SHA-256 `0f5021d7554d245b6f58c407e284fe7ffa9ea462f567941be5062ae4670b3140`
her aktarım yönünde doğrulandı.

| Test alanı | Sonuç |
|---|---|
| Client2ConnectionTest | PASS |
| InsecureTextIntegrationTest | PASS |
| AesIvNonceTest | PASS |
| ManualAes128Test | PASS |
| ManualAesComparisonTest | PASS |
| DhSessionHandshakeTest | PASS |
| EcdhKeyExchangeTest | PASS |
| EcdhLocalTest | PASS |
| MlKemKeyExchangeTest | PASS |
| MlKemLocalTest | PASS |
| TransferMatrixIntegrationTest | PASS |
| RoomRoutingIntegrationTest | PASS |
| KeyExchangeMeasurementTest | PASS |

## Manuel AES karşılaştırması

FIPS 197 AES-128 vektöründe 16 byte girdi
`00112233445566778899aabbccddeeff`, anahtar
`000102030405060708090a0b0c0d0e0f` ve beklenen şifreli blok
`69c4e0d86a7b0430d8cdb78070b4c55a` idi. Elle yazılmış AES ve JCA
`AES/ECB/NoPadding` aynı çıktıyı verdi; iki çözme de özgün girdiyi geri verdi.
Elle AES-CBC testleri 0, 1, 15, 16, 17 ve 1024 byte uzunluklarda geçti.

## Çalıştırma ortamı ve bağımlılıklar

- Eclipse Temurin OpenJDK/JDK `25.0.5.1+2` (Windows x64); derleme
  `javac --release 25 -encoding UTF-8` ile yapıldı.
- ML-KEM sağlayıcısı: JDK içindeki `SunJCE 25`.
- AES karşılaştırması: JDK JCA `AES/ECB/NoPadding`; manuel blok AES
  `common.crypto.ManualAes128` içinde uygulanmıştır.
- Harici kriptografi veya test kütüphanesi kullanılmıyor.
- JDK, sistem Java/PATH ayarları değiştirilmeden proje içindeki Git'e dahil
  edilmeyen `tmp/jdk-25.0.5.1+2` klasörüne kuruldu; arşiv SHA-256 özeti
  `849d380ab0a64d9098e7d3a2de28beb73841c3b255c8284f019ccd8748c5eb5b` olarak
  doğrulandı.

Test sırasında entegrasyon yardımcılarındaki ACK, paket sırası ve kimlik
varsayımları düzeltildi: önceki PDF ACK'leri metin/paket sıralarını bozmadan ele
alınıyor, sırasız PDF parçası doğrulanmış ERROR yanıtıyla kontrol ediliyor ve oda
testi ayrı eş kimlikleri kullanıyor. Oda testi PDF gönderme ACK'lerini de doğruluyor.

Bu otomatik testler gerçek sunucuyu ve Client-1'in kullandığı ortak bağlantı,
çerçeveleme ve PDF aktarım bileşenlerini kullanır; masaüstü GUI'sine fareyle
tıklama testi yapmaz.
