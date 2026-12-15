# İki bilgisayarlı LAN ve Wireshark doğrulaması

15 Aralık 2026’da sunucu ve Client-2 bir Windows 11 bilgisayarında, Client-1 ikinci fiziksel bilgisayarda çalıştırıldı. Client-1, Wi-Fi üzerinden `10.41.147.166` adresinden `10.41.147.218:5000` adresine bağlandı. Client-2 sunucuya `127.0.0.1:5000` üzerinden bağlandı. İki istemci `Genel` odasını kullandı.

## İki uçtan paket kayıtları

- [İstemci Wi-Fi yakalaması](../../captures/lan/istemci-lan.pcapng) · 228 TCP paketi
- [Sunucu Wi-Fi yakalaması](../../captures/lan/sunucu-lan.pcapng) · 215 TCP paketi
- [Sunucu Güvensiz Mod ön denemesi](ekran-goruntuleri/lan-sunucu-guvensiz.jpg) ve [istemci ECDH yakalaması](ekran-goruntuleri/lan-istemci-ecdh.jpg)

Her iki yakalama Client-1 ile sunucu arasındaki Wi-Fi trafiğini içeriyor. Bağlantılar Client-1’in geçici TCP portuyla eşleştirildi. Her bağlantının iki yönündeki TCP veri akışları TShark ile yeniden birleştirildi ve byte düzeyinde eşleşti. Yakalanan paket sayıları iki uçta farklıydı.

| Mod | Client-1 portu | İstemci → sunucu (byte) | Sunucu → istemci (byte) | Uygulama verisi |
|---|---:|---:|---:|---|
| Güvensiz Mod | 51155 | 2.241 | 2.294 | İki açık metin ve iki PDF |
| ECDH-P256 | 54852 | 3.307 | 3.437 | 4 / 5 AES-GCM zarfı |
| ML-KEM-768 | 52725 | 4.727 | 4.929 | 5 / 5 AES-GCM zarfı |
| RSA-2048 | 62113 | 3.534 | 3.840 | 4 / 5 AES-GCM zarfı |
| DH-2048 | 62116 | 3.922 | 4.056 | 4 / 5 AES-GCM zarfı |

Tablodaki baytlar TCP başlıkları hariç yeniden birleştirilen TCP verisidir ve el sıkışma ile uygulama aktarımını içerir. Zarf sayıları şifreli kontrol iletilerini de kapsar. Dört güvenli akışta deneme metinleri, `LAN-C2-test.pdf` adı ve `%PDF-` başlığı açık olarak bulunmadı.

## LAN’da el sıkışma çerçeveleri

Yöntem seçimi ile `HANDSHAKE_SUCCESS` arasındaki TCP yükü taşıyan çerçeveler, her yön için alıcı taraftaki yakalamadan sayıldı. `frame.len` Ethernet ve TCP/IP başlıklarını da kapsar. Salt TCP onayları ve yinelenen aynı TCP aralıkları toplamın dışında tutuldu. Her satır bir LAN oturumunu gösterir. [10’ar oturumun uygulama baytı ve süre ortalamaları](../measurements/2026-12-08-local/README.md) ayrı deneyde alınmıştır.

| Yöntem | İstemci → sunucu paket / byte | Sunucu → istemci paket / byte | Toplam (byte) |
|---|---:|---:|---:|
| RSA-2048 | 4 / 669 | 4 / 789 | 1.458 |
| DH-2048 | 4 / 1.065 | 4 / 1.009 | 2.074 |
| ECDH-P256 | 4 / 446 | 4 / 386 | 832 |
| ML-KEM-768 | 5 / 1.920 | 5 / 1.932 | 3.852 |

## Aktarım sonucu

Beş modun her birinde iki yöne metin ve 1.454 byte boyutundaki sentetik test PDF’si gönderildi. Sunucudaki 10 PDF kopyasını, Güvensiz Mod’da Client-2’nin kaydettiği dönüş dosyasını ve Güvensiz Mod yakalamasının iki yönünden yeniden oluşturulan PDF’leri kaynakla karşılaştırdık. SHA-256 özetleri eşleşti.

`2b3ef7ae5266b4e174766fd520be8737d45db9b290e7445d1b3c14432d208b0f`

İstasyonlarda ağ arayüzü değiştiğinde Client-1’e sunucunun güncel Wi-Fi adresi girildi. Bağlantılar Windows `Test-NetConnection` ile doğrulandı. [Güncellenmiş teknik rapor](../guvenli-haberlesme-teknik-rapor.pdf)
