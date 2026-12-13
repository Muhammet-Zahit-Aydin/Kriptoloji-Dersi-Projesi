# Manuel AES ve Java AES karşılaştırma kaydı

## Doğrulama vektörü

Test sınıfı: `tests.ManualAesComparisonTest`  
Kaynak: FIPS 197, Appendix B, AES-128.

| Alan | Değer |
|---|---|
| Girdi (16 byte) | `00112233445566778899aabbccddeeff` |
| Anahtar (16 byte) | `000102030405060708090a0b0c0d0e0f` |
| Beklenen çıktı | `69c4e0d86a7b0430d8cdb78070b4c55a` |
| Manuel AES gerçek çıktı | `69c4e0d86a7b0430d8cdb78070b4c55a` |
| Java AES gerçek çıktı | `69c4e0d86a7b0430d8cdb78070b4c55a` |
| Manuel parametreler | AES-128 tek blok; dolgu yok; IV yok |
| Java parametreleri | `AES/ECB/NoPadding`; dolgu yok; IV yok |

Girdi ve anahtar iki uygulamada da aynıdır. Test, iki gerçek çıktıyı hem beklenen
FIPS çıktısıyla hem de birbirleriyle karşılaştırır; ayrıca iki çözme işleminin
özgün 16 byte girdiyi geri verdiğini doğrular. Herhangi bir çıktı uyuşmazlığı
başarısız testtir.

## Dolgu, kip ve IV notları

Bu blok karşılaştırmasında dolgu, zincirleme kip ve IV kullanılmaz. Böylece
karşılaştırma AES-128 blok dönüşümünü sınar ve kip/çerçeveleme farklarını dışarıda
bırakır.

Uygulamadaki `ManualAes128CbcCryptoService` bunun üzerine CBC kipini uygular,
16 byte rastgele IV üretip şifreli verinin başına koyar ve PKCS#7 dolgusu ekler.
Tam 16 byte girişte de tam bir dolgu bloğu eklenir. CBC şifreli çıktısı bu nedenle
ham blok vektörüyle doğrudan karşılaştırılamaz. Java kıyaslaması bilerek
`AES/ECB/NoPadding` olarak seçilmiştir; Java'nın CBC/PKCS5Padding seçimi AES blok
boyutu için PKCS#7 ile aynı bayt dolgusunu üretse de rastgele IV'ler eşitlenmeden
CBC şifreli çıktıları eşit olmak zorunda değildir. CBC testi yapılırken aynı IV,
kip ve dolgu kullanılmalı; IV şifreli veriden ayrı olarak karşılaştırma
parametresi kabul edilmelidir.

Çalıştırıldığında test ayrıca girdi, anahtar, beklenen ve her iki gerçek çıktıyı,
Java dönüşümünü, kipi, dolgu ve IV parametrelerini terminale yazar. Bu kayıt rapora
aktarılabilir.

## Son regresyon kaydı

2026-12-13 tarihinde `tests.ManualAes128Test` ve
`tests.ManualAesComparisonTest` JDK `25.0.5.1+2` ile çalıştırıldı; ikisi de
geçti. FIPS 197 bloğunda manuel ve Java çıktılarının ikisi de
`69c4e0d86a7b0430d8cdb78070b4c55a` oldu. Manuel CBC gidiş-dönüşü 0, 1, 15, 16,
17 ve 1024 byte girdilerde geçti. Java karşılaştırması JDK içindeki JCA
`AES/ECB/NoPadding` dönüşümünü kullandı; harici AES kütüphanesi yok.

Aynı JDK ile tam proje derlemesi ve README'deki 13 test sınıfı başarılı oldu.
Client-1 aktarım matrisi Güvensiz Mod, DH-2048, RSA-2048, ECDH-P256 ve ML-KEM-768
kiplerinin her birinde metin ve PDF'yi iki yönde doğruladı (20/20 PASS).
Ayrıntılı sonuçlar `docs/client1-son-regresyon.md` içinde yer alır.
