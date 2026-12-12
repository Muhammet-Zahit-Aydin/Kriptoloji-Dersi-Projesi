# Client-2 Wireshark analizi

12 Aralık 2026 tarihinde Güvensiz Mod, RSA-2048, DH-2048, ECDH-P256 ve ML-KEM-768 için beş gerçek TCP yakalaması alındı. Her modda iki yönde metin ve PDF gönderildi. Alıcı ve sunucu PDF kopyalarının kaynakla byte düzeyinde ve SHA-256 ile eşleştiği aktarım senaryosunda doğrulandı.

## Yakalama koşulları

- Kayıt bilgisayarı: Hasan'ın Windows 11 bilgisayarı (26H2, yapı 26300, Intel Core i7-13620H).
- Yazılım: Wireshark/Dumpcap/TShark 4.6.1, Npcap 1.10.5, OpenJDK 25.0.2, proje sürümü `2dede08`.
- Topoloji: Client-2, Client-1 test eşi ve sunucu aynı bilgisayarda. Adresler IPv4 loopback `127.0.0.1`. Kayıt arayüzü `\Device\NPF_Loopback`.
- Yakalama filtresi: `ip and host 127.0.0.1 and tcp port <sunucu-portu>`. Her mod için ayrı sunucu portu seçildi. Dosyalar iki TCP bağlantısını içeriyor. Aşağıdaki numaralar yalnızca Client-2 ile sunucu arasındaki **akış 1** için geçerli.
- Senaryo: `Client2Connection` ve gerçek `Server.serve` kullanıldı. Client-1 rolü, mevcut `TransferMatrixIntegrationTest` senaryosunun tek modlu geçici sürümüyle çalıştırıldı. Aynı mod iki uçta seçildi. Ek parola şifrelemesi kapalıydı. Kaynaklar 77.117 byte olan ve yalnızca örnek metin içeren iki test PDF'siydi.

## Dosyalar ve paket numaraları

**Giden** Client-2 → sunucu, **gelen** sunucu → Client-2 yönüdür. Saatler İstanbul saatidir. Her dosyada Client-2 bağlantısının SYN paketi 8, yöntem seçimi paketi 17'dir.

| Kayıt | Saat | Client-2 portu → sunucu portu | Oturum ACK | Metin giden / gelen | PDF START, ilk CHUNK başlangıcı, END (giden) | PDF START, ilk CHUNK başlangıcı, END (gelen) |
|---|---|---|---:|---|---|---|
| [Güvensiz Mod](../../captures/insecure/client2-insecure-loopback.pcapng) | 15:33:53 | 50820 → 50817 | 21 | 49 / 45 | 909, 913, 1652 | 79, 184, 901 |
| [RSA-2048](../../captures/rsa/client2-rsa-loopback.pcapng) | 15:33:59 | 50846 → 50844 | 29 | 65 / 61 | 1189, 1193, 2027 | 77, 270, 1181 |
| [DH-2048](../../captures/dh/client2-dh-loopback.pcapng) | 15:34:04 | 50871 → 50869 | 29 | 65 / 61 | 1189, 1193, 2078 | 77, 301, 1181 |
| [ECDH-P256](../../captures/ecdh/client2-ecdh-loopback.pcapng) | 15:34:09 | 50906 → 50904 | 29 | 65 / 61 | 1190, 1194, 2064 | 77, 313, 1182 |
| [ML-KEM-768](../../captures/mlkem/client2-mlkem-loopback.pcapng) | 15:34:15 | 50929 → 50927 | 37 | 81 / 77 | 1205, 1209, 2109 | 93, 321, 1197 |

RSA, DH ve ECDH kayıtlarında sunucunun anahtar paketi 21, Client-2'nin yanıtı 25 numaralı pakettedir. ML-KEM'de sunucu açık anahtarı 21 ve 25 numaralı paketlere yayılır. Client-2 kapsülü 29 ve 33 numaralı paketlere yayılır. 33 numaralı paket anahtar doğrulama zarfını da taşır.

## Wireshark ekran görüntüleri

Her kayıt Wireshark masaüstü uygulamasında **TCP Akışı izle** penceresinde, `tcp.stream eq 1` filtresiyle ve iki yön birlikte gösterilerek açıldı. Güvensiz Mod görüntüsünde deneme mesajlarının yön ve mod etiketleri okunuyor. Dört güvenli modun görüntülerinde `KRIPTO1S:` oturum zarfları görülüyor. TShark görselleri, metin ve ilk PDF parçasını tabloya karşılık gelen paket numaralarıyla gösteriyor.

| Mod | Wireshark ekran görüntüsü | Paket numaralı TShark görseli |
|---|---|---|
| Güvensiz Mod | [TCP akışı](ekran-goruntuleri/insecure.jpg) | [Metin ve PDF](akis-kanitlari/insecure.png) |
| RSA-2048 | [TCP akışı](ekran-goruntuleri/rsa.jpg) | [Metin ve PDF](akis-kanitlari/rsa.png) |
| DH-2048 | [TCP akışı](ekran-goruntuleri/dh.jpg) | [Metin ve PDF](akis-kanitlari/dh.png) |
| ECDH-P256 | [TCP akışı](ekran-goruntuleri/ecdh.jpg) | [Metin ve PDF](akis-kanitlari/ecdh.png) |
| ML-KEM-768 | [TCP akışı](ekran-goruntuleri/mlkem.jpg) | [Metin ve PDF](akis-kanitlari/mlkem.png) |

## TCP akışında görülenler

**Güvensiz Mod.** `Follow TCP Stream` ile yeniden birleştirilen akışta `C1->C2 [INSECURE]` ve `C2->C1 [INSECURE]` metinleri doğrudan bulunur. PDF, `KRIPTO1:` önekli START/CHUNK/END çerçevelerinde Base64 ile taşınır. Önekten sonraki Base64 açılıp CHUNK veri alanları sırayla birleştirildiğinde iki PDF'nin de `%PDF-1.4` başlığı, 77.117 byte boyutu ve aşağıdaki sayfa metni elde edildi.

| Yön | PDF sayfasından okunan metin | Yeniden birleştirilen PDF'nin SHA-256 özeti |
|---|---|---|
| Giden | `Client2 -> Client1 matris PDF icerigi` | `548b3273d081c391c17fe3f8f61ce1498a18cc47164ca15c8e05bdfcb8171a86` |
| Gelen | `Client1 -> Client2 matris PDF icerigi` | `7ddf151f6f33bcbf280c030652234abd4670cbef0a7ffb99363a383742d3f559` |

**Dört güvenli mod.** Başarılı oturum ACK'sinden sonraki metin ve PDF verileri `KRIPTO1S:` önekli AES-128-GCM oturum zarflarındadır. İki yönün yeniden birleştirilmiş akışında deneme metinleri, PDF adları, PDF içindeki örnek metin ve `%PDF-` başlığı bulunmadı. Zarfın Base64 gövdesi 12 byte nonce, şifreli yük ve 16 byte doğrulama etiketi taşır. Anahtar değişimi metodu ve el sıkışmanın açık anahtar, kapsül veya RSA ile sarılmış anahtar paketleri kendi dış çerçevelerinde görülebilir. Bu gözlem, bu yakalamalardaki uygulama yüklerine aittir.

## Wireshark'ta yeniden inceleme

1. İlgili `.pcapng` dosyasını açın. Görüntüleme filtresine `tcp.stream == 1` yazın.
2. Tablodaki metin veya PDF paketlerinden birini seçip **Analyze → Follow → TCP Stream** yolunu açın. Yön açılır menüsünden ilgili port çiftini seçin. `ASCII` metin işaretlerini ve çerçeve öneklerini, `Raw` ise yeniden birleştirilmiş byte'ları gösterir. [Wireshark Follow Stream kılavuzu](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvFollowStreamSection.html)
3. PDF için Java ObjectStream blok başlıklarını ve iki byte UTF uzunluk alanını ayırın. `KRIPTO1:` çerçevelerinin Base64 gövdesini çözün. Tür 2 çerçevesinde gönderen/alıcı UTF alanlarından ve 16 byte dosya kimliğinden sonra 4 byte sıra, 4 byte uzunluk ve parça verisi gelir. Parçaları sıra numarasıyla birleştirin.

Terminalde aynı akışı yeniden birleştirmek için proje kökünden:

```powershell
& 'C:/Program Files/Wireshark/tshark.exe' -n -r 'captures/insecure/client2-insecure-loopback.pcapng' -q -z 'follow,tcp,raw,1'
```

[TShark kılavuzu](https://www.wireshark.org/docs/man-pages/tshark.html) · [Npcap loopback arayüzü](https://npcap.com/guide/npcap-devguide.html)
