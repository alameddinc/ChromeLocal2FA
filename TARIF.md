Local2FA (loc2fa): web sayfasındaki 2FA QR kodunu sağ tıkla kaydeden ve TOTP kodlarını cihazda üreten Chrome eklentisi; bu eklentinin arayüz, şifreleme, QR okuma ve mağaza paketi işleri bu repoda yapılır.

# Kim kullanır
2FA kodlarını telefon yerine tarayıcıda tutmak isteyen Chrome kullanıcıları. Sunucu, hesap ve bulut yoktur.
Veri `chrome.storage.local` içinde, PIN'den türetilen anahtarla şifreli durur.

# Ne nerede
- `manifest.json`: Chrome MV3 ayarı, izinler, sürüm numarası
- `service-worker.js`: sağ tık menüsü, QR akışı, yeni hesabı bekleme kuyruğuna yazma
- `content-script.js`: her sayfada çalışır; canvas, SVG ve blob görüntüyü alır
- `offscreen/`: görüntüden QR çözme (jsQR)
- `popup/`: açılır pencere. `popup.js` PIN, şifreleme, kod listesi, düzenleme, dışa/içe aktarma işlerinin hepsini yapar
- `shared/`: eşitlemenin ortak çekirdeği (ES modülü; birleştirme, şifreleme, üyelik günlüğü, eşleşme, kurtarma). Henüz hiçbir ekran yüklemez. `vectors.json` sabittir: değeri değişirse biçim bozulmuştur, yeniden üretme
- `lib/`: repoya kopyalanmış üçüncü taraf kütüphaneler (jsQR, otpauth, qrcode-generator)
- `utils/`: **çalışan kod değil**; hiçbir dosya yüklemez, yalnız referanstır
- `README.md`, `SECURITY.md`, `PRIVACY.md`: tanıtım, tehdit modeli, gizlilik metni

Akış: sağ tık → `service-worker.js` → (gerekirse `content-script.js`) → `offscreen/` → `local2fa_pending` kuyruğu → PIN girilince `popup.js` ana kasaya ekler.

# Nasıl çalıştırılır
Build ve paket kurulumu yok, `package.json` yok.
1. Chrome'da `chrome://extensions` aç, Developer mode'u aç.
2. "Load unpacked" ile repo klasörünü seç.
3. Kod değişince aynı sayfada eklentiyi, ardından açık web sayfalarını yenile.

Bu adımlar agent sandbox'ında **denenmedi**: Chrome orada açılmıyor.

# Testler
Linter ve CI **yok**. Komutları repo kökünde çalıştır.

Veri kaybı testleri (sahte DOM ve depo; gerçek Chrome yerine geçmez):
```bash
node --test tests/data-loss.test.js
```

Ortak çekirdek testleri (Node 22.7+; Chrome ve mobilde denenmedi):
```bash
node --test tests/shared.test.mjs
```

Aşağıdakiler yalnız hızlı kontroldür, test yerine geçmez.

Söz dizimi:
```bash
for f in service-worker.js content-script.js offscreen/offscreen.js popup/popup.js lib/*.js; do node --check "$f" && echo "ok $f"; done
for f in utils/*.js; do node --input-type=module --check < "$f" && echo "ok $f"; done
python3 -m json.tool manifest.json > /dev/null && echo "manifest ok"
```

TOTP üretimi (RFC 6238 örneği, beklenen `94287082`):
```bash
node -e 'const O=require("./lib/otpauth.js"); console.log(new O.TOTP({algorithm:"SHA1",digits:8,period:30,secret:O.Secret.fromUTF8("12345678901234567890")}).generate({timestamp:59000}))'
```

Elle denenecekler (insan, gerçek Chrome, **sahte** hesapla): PIN kur, QR'ı sağ tıkla kaydet, kilitle ve aç, kodu kopyala, dışa/içe aktar.

# Sandbox'ta denenenler (2027-01-01, macOS, Node 25.3)
| Komut | Sonuç |
|---|---|
| Söz dizimi ve manifest kontrolü | Çalıştı, 10 JS dosyası ve manifest sağlam |
| TOTP örneği | Çalıştı, `94287082` |
| `popup.js` akışını Node'da sahte `chrome` nesnesiyle koşmak | Çalıştı; betik repoda yok |
| Chrome headless ile `popup.html` açmak | Çalışmadı, çıkış 21 (ProcessSingleton soketi açılamıyor) |
| Eklentiyi Chrome'a yüklemek, sağ tık, QR okuma | Denenmedi |
| `git fetch` | Denenmedi; iş talimatı sandbox'ta çalışmadığını söylüyor |

# Canlıya çıkış (yalnız yetkili insan yapar)
Repoda yayın betiği, otomasyon ya da mağaza bağlantısı yok. Chrome Web Store'da yayında olup olmadığı repodan anlaşılmıyor; sahibine sor.
Chrome eklentilerinde olağan yol:
1. PR main'e alınır, `manifest.json` içindeki `version` artırılır.
2. Eklenti dosyaları zip'lenir (`.git` ve belgeler hariç; `*.zip` zaten gitignore'da).
3. Zip, Chrome Web Store geliştirici panelinden yüklenir ve incelemeye gönderilir.

Agent zip yüklemez, mağazaya girmez, main'e yazmaz.

# Dokunma
Kart açıkça istemedikçe:
- `lib/`: elle düzenleme. Sürümler `SECURITY.md` içinde yazar.
- Şifreleme değerleri: PBKDF2 tur sayıları (600.000 ve 300.000), salt'lar, `local2fa-pending-salt-v1`. Değişirse var olan kullanıcılar verisini açamaz.
- `local2fa_*` depolama anahtarlarının adı ve veri biçimi. Aynı neden; değişecekse geçiş kodu gerekir.
- `manifest.json` izinleri: yeni izin kullanıcıya uyarı çıkarır ve mağaza incelemesini etkiler.
- Dışarıya yeni ağ isteği, analitik ya da CDN ekleme: `PRIVACY.md` sözünü bozar.
- Gerçek 2FA anahtarı, `local2fa-backup-*.json` ve `*.pem` repoya konmaz. Yedek dosyası **şifresizdir** ve gitignore'da yoktur.

# Bilinen tuzaklar
- PIN değişimi hesapları bellekte yeniden şifreler ve diske tek seferde yazar (`savePin`). KAN-27'den önceki sürüm hesapları siliyordu; bu sırayı bozma, gerçek veriyle deneme.
- `loadAccounts` ve `mergePendingAccounts` okuyamazsa hata fırlatır. Hatayı yutup boş liste dönme; sonraki kayıt kasanın üstüne yazar.
- Bekleme kuyruğunun anahtarı, yanında duran PIN hash'inden türetilir. Depoyu okuyan biri PIN'siz açabilir; `SECURITY.md` tersini söyler.
- `derivePendingKey` hem `service-worker.js` hem `popup.js` içinde vardır; ikisi aynı kalmalı.
- `utils/` içini düzeltmek eklentiyi değiştirmez; asıl kod `popup/popup.js`.
- `sendNotification` bildirim göstermez: başarıda "!", hatada kırmızı "ERR" rozeti 3 saniye görünür, ayrıntı service worker konsolundadır.
- Aynı hesap denetimi issuer, label ve anahtara bakar. `isSameAccount` hem `popup/popup.js` hem `service-worker.js` içinde vardır; ikisi aynı kalmalı.
- Sayaç ve halka hep 30 saniyeye göre çizilir; 60 saniyelik hesapta süre yanlış görünür.
- Issuer ikonları Google'ın favicon servisinden gelir; yani popup açıkken dışarı istek gider.
- README'deki klon adresi (`local2fa`) bu reponun adresinden (`alameddinc/ChromeLocal2FA`) farklı.
