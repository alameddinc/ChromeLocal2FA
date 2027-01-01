# loc2fa eşitleme tasarımı

Durum: **öneri, sahibinin onayını bekliyor** (KAN-23, 1 Ocak 2027). Ürün kodu içermez.
Eklenti, mobil, sunucu ve test kartları aşağıdaki liste onaylanmadan başlamaz.

## Onaylanacak kararlar

| # | Karar | Öneri | Ayrıntı |
|---|---|---|---|
| K1 | Önce düzeltilecek hata | **Eklentide PIN değiştirmek bugün bütün hesapları siliyor.** Eşitlemeden bağımsız, acil kart açılsın | [§0.3](#03-eşitlemeden-önce-düzeltilmesi-gerekenler) |
| K2 | Eşitleme yöntemi | Yalnız şifreli veri tutan küçük bir sunucu | [§1](#1-eşitleme-yöntemi) |
| K3 | Şifreleme | Rastgele 256 bit kasa anahtarı, AES-256-GCM; anahtar sunucuya açık gitmez, PIN'den türetilmez | [§2](#2-güvenlik) |
| K4 | Eşleşme | QR'ı eklenti gösterir, telefon okutur; 2 dakika geçerli, tek kullanımlık; telefondaki 6 haneli kod eklentiye yazılır | [§3](#3-qr-ile-eşleşme) |
| K5 | Kayıp cihaz ve kurtarma | Çıkarılan cihaz yeni veri alamaz, ama üstündeki hesaplar **uzaktan silinmez**; silmeyi yalnız o cihazın başındaki kişi onaylar. Eşitleme açılırken bir kez gösterilen kurtarma kodu. Kod ve bütün cihazlar kaybolursa veri **geri gelmez** | [§4](#4-kayıp-telefon-ve-kurtarma) |
| K6 | Çakışma | Alan bazında son değişiklik geçerli; silmenin görmediği düzenleme hesabı geri getirir; silinen hesap 30 gün çöp kutusunda kalır; kalıcı silinen anahtar eski kopyadan geri gelmez | [§5](#5-çakışma) |
| K7 | Mobil teknoloji | React Native + Expo | [§6](#6-mobil-teknoloji) |
| K8 | Mevcut kullanıcılar | Veri yalnız eşitleme açılınca taşınır; eski kayıt doğrulama bitene kadar silinmez | [§7](#7-mevcut-kullanıcıların-geçişi) |

Kartta belirsiz bırakılan, **kararı sahibine ait** üç konu:

| # | Soru | Seçenekler | Öneri |
|---|---|---|---|
| S1 | Mobil uygulama nerede dursun? | Bu repo / ayrı repo | **Bu repo** (`mobile/`, `shared/`, `server/`). Birleştirme ve şifreleme kodu eklentiyle ortak; ayrı repoda iki kopya zamanla ayrışır. Bedeli: eklenti paketine bu klasörlerin girmediği denetlenmeli |
| S2 | Sunucu nerede barındırılsın? | Cloudflare / kendi sunucumuz / yönetilen veritabanı | **Cloudflare Workers + Durable Objects**, AB veri bölgesiyle. Hesabı ve alan adını sahibi açar |
| S3 | Eşitleme varsayılan açık mı? | İsteğe bağlı / varsayılan açık | **İsteğe bağlı, kapalı gelir.** Ürün bugün "veri cihazdan çıkmaz" diyor; kullanıcı açmadan sunucuya istek gitmemeli |

---

## 0. Bugünkü eklenti

Kaynak: bu repodaki kod (`manifest.json` sürüm 1.0.0).

### 0.1 Hesaplar nerede ve nasıl duruyor

Hepsi `chrome.storage.local` içinde:

| Anahtar | İçerik |
|---|---|
| `local2fa_encrypted` | `{iv, ciphertext}`: bütün hesap dizisi, AES-256-GCM |
| `local2fa_salt` | Şifreleme anahtarının tuzu (PBKDF2-SHA256, 300.000 tur, girdi PIN) |
| `local2fa_pin_hash`, `local2fa_pin_hash_salt` | PIN doğrulama özeti (PBKDF2-SHA256, 600.000 tur) |
| `local2fa_pending` | Sağ tıkla eklenip henüz ana listeye alınmamış hesaplar |
| `local2fa_failed_attempts`, `local2fa_lockout` | 5 hatalı denemede 30 saniye kilit |

Hesap biçimi: `{issuer, label, secret, algorithm, digits, period, createdAt}`. **Kimlik (id), değişiklik zamanı ve silme kaydı yok**; eşitleme için üçü de gerekli. Yalnız TOTP destekleniyor.

PIN her açılışta sorulur; çözülmüş liste ve anahtar yalnız popup açıkken bellektedir. Servis çalışanı ana listeyi çözemez, yeni hesabı `pending` kuyruğuna yazar, popup PIN'den sonra birleştirir.

İzinler: `contextMenus`, `storage`, `offscreen`, `activeTab`, `clipboardWrite` ve `<all_urls>`. `<all_urls>` zaten olduğundan eşitleme sunucusu için **yeni izin gerekmez**.

### 0.2 Bugünkü korumanın sınırı

- PIN 4–6 hanedir, yani en çok 1.000.000 olasılık. Tarayıcı profilini kopyalayan biri tuz ve şifreli veriyi birlikte alır, 30 saniyelik kilide takılmadan kendi makinesinde paralel dener. `SECURITY.md`'deki "6 hane ≈ 139 saat" tek sıralı deneme hesabıdır, güvence sayılmamalı.
- `pending` anahtarı, aynı depoda duran PIN özetinden türetilir. Depoyu okuyan bu kuyruğu PIN'siz çözebilir.
- Bilinen servislerin simgeleri `google.com/s2/favicons` adresinden çekilir; Google hangi servislerin kullanıldığını görebilir.

### 0.3 Eşitlemeden önce düzeltilmesi gerekenler

1. **PIN değiştirmek bütün hesapları siliyor.** `btn-change-pin` (`popup/popup.js:1020`) ana kaydı siler, hesapları `pending`'e **şifresiz** dizi olarak yazar. Yeni PIN'den sonra `mergePendingAccounts` (`popup/popup.js:276`) şifreli nesne bekler, çözemez ve kuyruğu siler. `popup.js` sahte depo ile çalıştırılarak doğrulandı: önce 1 hesap, sonra 0. Kullanıcı yeni PIN'i girmeden popup'ı kapatırsa anahtarlar diskte düz metin kalır. Düzeltme gelene dek çözüm: önce dışa aktarmak.
2. **Okuma hatası boş liste sayılıyor.** `loadAccounts` (`popup/popup.js:248`) çözme hatasında `[]` döner; sonraki kayıt asıl verinin üstüne yazar. Hata gösterilmeli, yazma durmalı. Servis çalışanındaki kuyrukta da aynı desen var.
3. **Aynı adlı ikinci hesap sessizce düşüyor.** Tekrar denetimi yalnız `issuer + label`'a bakar; farklı anahtarlı ikinci hesap kuyruktan ve içe aktarmadan atılır.

---

## 1. Eşitleme yöntemi

| Seçenek | Artı | Eksi |
|---|---|---|
| A. Cihazdan cihaza (yerel ağ / WebRTC) | Veri sunucuda durmaz | İki cihaz aynı anda açık olmalı. Popup çoğu zaman kapalı. WebRTC yine tanıştırma sunucusu ister |
| B. Kullanıcının bulutu (`chrome.storage.sync`, iCloud, Drive) | Bizim sunucumuz yok | `storage.sync` mobilde yok ve [toplam 100 KB, öğe başına 8 KB](https://developer.chrome.com/docs/extensions/reference/api/storage). iCloud Android'i kapsamaz. Drive, Google hesabı ve OAuth ister |
| **C. Şifreli veri tutan sunucu** | Cihazların aynı anda açık olması gerekmez, iki platformda aynı çalışır, kurtarma mümkün | İşletilecek bir parça ve görülen üstveri |

**Öneri: C.** "Telefonda ekle, eklentide gör" şartını cihazlar farklı zamanda açıkken karşılayan, platformdan bağımsız tek seçenek.

### Sunucu ne saklar

Kasa başına **tek bir şifreli paket**, sürüm numarası, cihazların açık anahtarları ve imzalı üyelik günlüğü. Hesap başına kayıt tutmak da düşünüldü; 2FA kasası küçük olduğu için gereksiz (ölçüm: 500 hesap ≈ 190 KB JSON). Tek paket hesap sayısını gizler, anahtar yenilemeyi tek işleme indirir.

Yazma koşulludur: istemci "sürüm 41'in üstüne yazıyorum" der. Sunucu 42'deyse reddeder; istemci yeni paketi indirir, birleştirir, yeniden dener. Birleştirmeyi **yalnız istemci** yapar.

### Çevrimdışı davranış

Her cihaz bütün kasanın şifreli kopyasını tutar. Kod üretmek, eklemek, düzenlemek ve silmek internetsiz çalışır; değişiklik yerelde bekler.

Eşitleme anları: kilit açılınca, değişiklikten hemen sonra, ekran açıkken 30 saniyede bir ve elle yenileyince. **PIN girilmeden arka planda eşitleme yoktur**; anahtar o sırada kilitlidir. Popup yarıda kapanırsa `kirli` işareti kalır ve sonraki açılışta sürer.

### Barındırma ve maliyet

| Seçenek | Maliyet | Değerlendirme |
|---|---|---|
| **Cloudflare Workers + Durable Objects** | Ücretsiz katman; sonra ayda en az 5 $ | Kasa başına tek nesne, koşullu yazmayı doğal sağlar; sunucu bakımı yok |
| Kendi sunucumuz (VPS) | Aylık sabit | Yama, yedek, sertifika ve izleme bize kalır |
| Yönetilen veritabanı + işlev | Değişken | İki ayrı parça; bu kadar küçük veri için fazla |

**Öneri: Cloudflare.** Resmî sınırlar (1 Ocak 2027'de okundu):

- Ücretsiz: [günde 100.000 istek](https://developers.cloudflare.com/workers/platform/pricing/), [günde 100.000 satır yazma, toplam 5 GB](https://developers.cloudflare.com/durable-objects/platform/pricing/). Sınır aşılırsa işlemler hata verir; uygulama bunu çevrimdışı gibi ele alır.
- Ücretli: [ayda en az 5 $, 10 milyon Worker isteği dahil, sonrası milyonu 0,30 $](https://developers.cloudflare.com/workers/platform/pricing/); [Durable Objects'te 1 milyon istek dahil, sonrası milyonu 0,15 $](https://developers.cloudflare.com/durable-objects/platform/pricing/).
- [Satır/değer üst sınırı 8 MB](https://developers.cloudflare.com/durable-objects/platform/limits/). Biz paketi 1 MB ile sınırlarız.
- [Veri AB bölgesine sabitlenebilir](https://developers.cloudflare.com/durable-objects/reference/data-location/); nesne kimliği faturalama ve hata ayıklama için bölge dışında da kaydedilebilir.

Tahmin (varsayım: kullanıcı başına günde 80 istek): ücretsiz katman yaklaşık **1.250 günlük kullanıcıya** yeter; 10.000 kullanıcıda ayda yaklaşık **13 $**. Ayrıca [Apple geliştirici üyeliği yıllık 99 $](https://developer.apple.com/programs/whats-included/) ve [Google Play bir kezlik 25 $](https://support.google.com/googleplay/android-developer/answer/6112435).

---

## 2. Güvenlik

### 2.1 Tehdit modeli

| Saldırgan | Sonuç |
|---|---|
| Sunucuyu ele geçiren ya da işleten | Hesapları okuyamaz, geçerli paket üretemez. Silebilir, hizmeti kesebilir, eski paketi sunabilir ([2.5](#25-sunucu-eski-ya-da-sahte-veri-sunarsa)) |
| Ağı dinleyen | TLS altında uçtan uca şifreli veri |
| Eşleşme QR'ını gören | Tek başına yetmez ([§3](#3-qr-ile-eşleşme)) |
| Kilitli telefonu çalan | İşletim sistemi kilidi ve uygulama kilidiyle karşılaşır |
| **Kilidi açık cihazı ele geçiren** | O andaki bütün hesapları alabilir. Tasarım bunu önleyemez; yapılacaklar [§4](#4-kayıp-telefon-ve-kurtarma)'te |
| **Bilgisayar profilini kopyalayan** | Bugünkü gibi PIN'i deneyebilir. Eşitleme açıksa kasa anahtarını da alır ve çıkarılana kadar yeni eklenenleri okur |
| Zararlı uygulama güncellemesi | Kapsam dışı; yayın hesapları iki adımlı doğrulama ile korunmalı |

### 2.2 Sunucu neyi görür, neyi göremez

| Görür | Göremez |
|---|---|
| Rastgele kasa ve cihaz kimlikleri, cihaz açık anahtarları | **2FA anahtarları ve üretilen kodlar** |
| Cihaz sayısı; ekleme, çıkarma ve anahtar yenileme zamanları | Servis adı, kullanıcı adı, e-posta |
| Paketin 4 KB'ye yuvarlanmış boyutu, sürümü | Kesin hesap sayısı, hangi hesabın değiştiği |
| IP adresi, istek zamanı, istemci türü | Cihaz adları, PIN, kasa anahtarı, kurtarma kodu |

Boyut, hesap sayısı hakkında kaba bir fikir verir. Uygulama günlüğüne IP ve istek gövdesi yazılmaz; barındırma sağlayıcısı kendi düzeyinde IP görür. Kullanıcı hesabı, e-posta ve telefon numarası istenmez.

### 2.3 Şifreleme ve kütüphaneler

| Seçenek | Değerlendirme |
|---|---|
| Anahtarı PIN'den ya da paroladan türetmek | Kolay, ama sunucu sızarsa kısa PIN çevrimdışı denenir. **Elendi** |
| Signal/MLS türü grup protokolü | İleri gizlilik sağlar; küçük, uzun ömürlü bir kasa için fazla karmaşık |
| **Rastgele kasa anahtarı + cihaz başına sarma** | Standart yapı taşları, küçük kod, cihaz çıkarınca yenilenebilir |

**Öneri: üçüncüsü.**

| İş | Algoritma |
|---|---|
| Kasa paketi | AES-256-GCM, her yazmada yeni 96 bit rastgele IV |
| Anahtar anlaşması | X25519 ([RFC 7748](https://www.rfc-editor.org/rfc/rfc7748)); tümü sıfır sonuç reddedilir |
| Anahtar türetme | HKDF-SHA256 ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)) |
| İstek ve üyelik imzası | Ed25519 ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)) |
| Yerel PIN | PBKDF2-SHA256, 600.000 tur ([OWASP'ın PBKDF2 önerisi](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)) |

GCM'de aynı anahtarla IV tekrarı güvenliği bozar. Rastgele IV için sınır [NIST SP 800-38D §8.3](https://nvlpubs.nist.gov/nistpubs/legacy/sp/nistspecialpublication800-38d.pdf)'te anahtar başına 2³² şifreleme olarak bilinir (PDF bu çalışmada açılamadı, uygulama kartında teyit edilsin). Bir kasa bu sayıya yaklaşmaz.

Kütüphaneler:

- **Eklenti:** yalnız tarayıcının Web Crypto API'si, yeni bağımlılık yok. [X25519](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/deriveBits) [Chrome 133](https://blogs.igalia.com/jfernandez/2025/02/28/can-i-use-secure-curves-in-the-web-platform/), [Ed25519](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/sign) [Chrome 137](https://blogs.igalia.com/jfernandez/2025/08/25/ed25519-support-lands-in-chrome-what-it-means-for-developers-and-the-web/) ile varsayılan açık geldi (sürümlerin kaynağı özelliği geliştiren Igalia). `minimum_chrome_version` **yükseltilmez**: eski Chrome'da [güncellemeler sessizce kesilir](https://developer.chrome.com/docs/extensions/reference/manifest/minimum-chrome-version). Destek yoksa yalnız eşitleme düğmesi kapanır.
- **Mobil:** AES-GCM ve rastgele sayı için [`expo-crypto`](https://docs.expo.dev/versions/latest/sdk/crypto/) (ek doğrulanmış veriyi destekler). X25519 ve Ed25519 için [`@noble/curves`](https://github.com/paulmillr/noble-curves), HKDF için [`@noble/hashes`](https://github.com/paulmillr/noble-hashes); ikisinin de bağımsız denetimi var. `@noble/ciphers` AES'i kullanılmaz: kendi belgesi [tabloların zamanlama sızdırdığını](https://github.com/paulmillr/noble-ciphers) yazıyor. noble, JavaScript'te kesin sabit zaman garantisi olmadığını da belirtir; kalan risk olarak kabul edilir.

Kuantum sonrası şifreleme ilk sürümde yok; paketteki `v` alanı geçiş için ayrıldı.

### 2.4 Anahtarlar: üretim ve saklama

| Anahtar | Üretim | Nerede durur |
|---|---|---|
| `VK` kasa anahtarı | İlk cihazda 32 rastgele bayt; her cihaz çıkarmada yenilenir | Cihazlarda yerel şifreli; sunucuda yalnız cihaz başına sarılmış |
| Cihaz anahtar çiftleri (`enc` X25519, `sig` Ed25519) | Her cihaz kendi üretir | Özel yarısı cihazdan çıkmaz |
| `LK` yerel anahtar | Her cihazda 32 rastgele bayt | Yerel kasayı ve yukarıdakileri şifreler |
| Kurtarma kodu | 160 rastgele bit | Yalnız kullanıcıda |

- **Eklenti:** `LK`, PIN'den türetilen anahtarla sarılır. PIN değişince yalnız bu sargı, tek yazmayla yenilenir; §0.3'teki kayıp türü oluşmaz. Chrome, `storage`'da [hassas veri için bellekteki `storage.session`'ı](https://developer.chrome.com/docs/extensions/reference/api/storage) önerir; diske yalnız şifreli biçim yazılır.
- **Mobil:** `LK`, `expo-secure-store` ile [iOS Keychain / Android Keystore](https://docs.expo.dev/versions/latest/sdk/securestore/) altında, `WHEN_UNLOCKED_THIS_DEVICE_ONLY` ile durur; [yedekten başka cihaza taşınmaz](https://support.apple.com/guide/security/keychain-data-protection-secb0694df1a/web). Kasa dosyası büyük olabileceği için Keychain'e değil, `LK` ile şifreli uygulama dosyasına yazılır.
- Mobil açılışta biyometri ya da cihaz parolası istenir. `requireAuthentication` ile saklanan değer [biyometri değişince okunamaz olur](https://docs.expo.dev/versions/latest/sdk/securestore/). Bu durumda "yeniden eşleştir ya da kurtarma kodunu gir" ekranı çıkar; sessizce boş kasa açılmaz.

### 2.5 Sunucu eski ya da sahte veri sunarsa

- Paketin kasa kimliği, dönemi ve sürümü AES-GCM'in ek doğrulanmış verisidir; değiştirilirse çözülmez.
- İstemci gördüğü en yüksek sürümü saklar, daha düşüğünü ya da aynı sürümde farklı içeriği reddeder ve uyarır.
- Sunucu cihaz ekleyemez: üyelik günlüğünün her satırını o anda etkin bir cihaz imzalar.
- **Kalan risk:** sunucu güncellemeyi saklayabilir. Çıkarılmış bir cihazla iş birliği yaparsa, çıkarmayı henüz görmemiş cihazları eski durumda tutabilir. Ekranda "son eşitleme" zamanı bu yüzden gösterilir.

---

## 3. QR ile eşleşme

| Seçenek | Değerlendirme |
|---|---|
| QR'da doğrudan kasa anahtarı | En basit; QR'ın tek fotoğrafı bütün kasayı verir. **Elendi** |
| QR'da yalnız açık anahtar | Fotoğraf okuma sağlamaz; ama QR'ı gören, telefonun yerine geçebilir |
| **QR'da geçici açık anahtar + tek kullanımlık sır, ardından 6 haneli kod** | Fotoğrafı çeken kodu tutturmak zorunda; fazladan adım yaklaşık 5 saniye |

**Öneri: üçüncüsü.** QR'ı hep eklenti gösterir, telefon okutur; çünkü kamera telefondadır. İki telefon eşleşirken QR'ı biri gösterir. Kamerasız iki bilgisayar, aynı telefonla sırayla eşleşir.

### 3.1 QR içeriği

```
local2fa://pair?v=1&p=<oturum, 16 bayt>&k=<geçici X25519 açık anahtarı, 32 bayt>&s=<tek kullanımlık sır, 16 bayt>&r=<have|need>
```

Değerler base64url. `r`: gösteren cihazda kasa var mı (`have`) yoksa katılmak mı istiyor (`need`). Kasa anahtarı, hesap bilgisi ve sunucu adresi QR'da **yoktur**. `s` sunucuya hiç gönderilmez.

**Süre:** QR 120 saniye geçerlidir, sayaç görünür. İlk okutan oturumu kapar, QR ekrandan kalkar. Kalan adımlar için 3 dakika vardır. Süreyi sunucu da uygular.

### 3.2 Akış

`E` QR'ı gösteren, `P` okutan. `‖` uzunluk önekli birleştirme. Her mesaj `HMAC-SHA256(s, adım ‖ p ‖ gövde)` taşır.

1. Eklentide "Telefon bağla". Popup [dışarı tıklanınca kapandığı](https://developer.chrome.com/docs/extensions/develop/ui/add-popup) için akış **ayrı sekmede** açılır ve PIN ister. E; `p`, `s`, geçici anahtar çifti `e` ve 16 baytlık `nE` üretir.
2. Telefonda "Cihaz ekle" → biyometri → QR okutulur. P; geçici çift `t` ve 16 baytlık `nP` üretir.
3. P → E: taahhüt `c = SHA256("l2fa-commit-v1" ‖ t.pub ‖ nP)`.
4. E → P: `nE`.
5. P → E: `t.pub`, `nP`. E, `c` ile karşılaştırır; uymazsa iptal.
6. İki taraf hesaplar:
   ```
   T   = SHA256("l2fa-pair-v1" ‖ p ‖ r ‖ e.pub ‖ t.pub ‖ nE ‖ nP)
   ss  = X25519(kendi özel, karşı açık)
   K1  = HKDF(ss, salt=s, info="E>P" ‖ T, 32)
   K2  = HKDF(ss, salt=s, info="P>E" ‖ T, 32)
   kod = HKDF(ss, salt=s, info="sas" ‖ T, 8) mod 1.000.000
   ```
7. Telefon 6 haneli kodu gösterir, kullanıcı **eklentiye yazar**. "Aynı mı?" diye sorulmaz; okumadan onaylanır. Üç yanlışta oturum iptal olur.
8. Katılan cihaz `{deviceId, encPub, sigPub, ad}` bilgisini K1/K2 ile şifreli yollar.
9. Kasası olan cihaz adı gösterip son onayı alır, üyelik günlüğüne imzalı `add` satırı ve yeni cihaz için sarılmış `VK` ekler, sonra `{vaultId, epoch, VK, logHead, rev}` bilgisini şifreli yollar.
10. Katılan cihaz kasayı indirir, kendi hesaplarıyla birleştirir ([§5](#5-çakışma)). Geçici anahtarlar silinir. Öbür cihazlar "Yeni cihaz eklendi: …" uyarısı gösterir.

Katılan cihaz başka bir eşitleme kasasındaysa hesapları yeni kasaya kopyalanır; eski kasadaki diğer cihazlar taşınmaz, ekranda bu yazar.

### 3.3 QR'ı başkası görürse

| Durum | Ne olur |
|---|---|
| Sonradan fotoğraf | Oturum kapanmıştır |
| Canlı görüp **önce** okutmak | Gerçek telefon "QR kullanılmış" der. Saldırganın kodu kullanıcının telefonunda görünmez, eklentiye yazılmaz |
| QR'ı görüp sunucuyu da yönetmek | Taahhüt yüzünden kod önceden denenemez; her girişimde şans milyonda birdir. Kısa kodun taahhütle güvenli oluşu [ZRTP'de (RFC 6189 §4.4.1.1)](https://www.rfc-editor.org/rfc/rfc6189) kullanılan yöntemdir |
| **Kullanıcıya sahte QR okutmak** | Gerçek risk: [Signal kullanıcılarına karşı uygulandı](https://cloud.google.com/blog/topics/threat-intelligence/russia-targeting-signal-messenger). Kod bunu tek başına durdurmaz |

Sahte QR'a karşı: eşleşme yalnız uygulamadaki "Cihaz ekle" ekranından başlar, sistem kamerası ya da bağlantı açamaz. `r=need` okutulunca "**Bu bilgisayar bütün 2FA hesaplarını görecek. QR'ı kendi eklentinden mi açtın?**" uyarısı ve ikinci biyometri onayı istenir. Diğer cihazlar uyarılır ve eklenen cihaz tek dokunuşla çıkarılabilir.

---

## 4. Kayıp telefon ve kurtarma

### 4.1 Cihazı çıkarmak

| Seçenek | Değerlendirme |
|---|---|
| Yalnız sunucu erişimini kapatmak | Çıkarılan cihazda `VK` kalır; sunucu verisi sızarsa yeni hesapları da okur |
| **Erişimi kapatmak + `VK`'yi yenilemek** | Yeni hesaplar çıkarılan cihazın bildiği anahtarla açılmaz |

**Öneri: ikincisi, tek işlemde.** Kalan herhangi bir cihazdan Ayarlar → Cihazlar → Çıkar:

1. Kullanıcı "Kayıp/çalındı" ya da "Artık kullanmıyorum" seçer.
2. Cihaz son kasayı indirip birleştirir, yeni `VK` üretir, `epoch`'u artırır, kasayı yeniden şifreler.
3. Yeni `VK`'yi **kalan** cihazlara ve kurtarma anahtarına sarar.
4. İmzalı `remove` satırı, sargılar ve yeni paket tek koşullu yazmayla gider; yarım durum oluşmaz. Eski paket sunucudan silinir.
5. Sunucu çıkarılan cihazın isteklerini reddeder ve ona imzalı `remove` satırını verir. Uygulama imzayı doğrularsa eşitlemeyi kapatır, yerel kasa durur. İmzasız ret yalnız uyarı gösterir.
6. "Kayıp/çalındı" seçildiyse çıkarılan cihaz ayrıca hemen kilitlenir. Biyometri, cihaz parolası ya da PIN ile açılınca sorar: "Bu cihaz kayıp diye çıkarıldı. Hesaplar **bu cihazdan** silinsin mi?" Seçenekler "Sakla" (varsayılan) ve "Sil"; "Sil" ikinci bir kimlik doğrulaması ister.

**Kural: cihaz çıkarma mesajı, imzalı olsa da, yerel kasayı sildiremez.** Uzaktan otomatik silme elendi: ele geçirilen tek telefon bütün cihazları sildirebilirdi. Zaten çevrimdışı tutulan telefonda da işe yaramazdı. Bedeli: kayıp telefondaki veri kendiliğinden silinmez; onu cihaz kilidi ve aşağıdaki yenileme listesi karşılar.

> **Çıkarmak, inmiş anahtarları geri almaz.** Telefon çevrimdışı tutulur ya da verisi kopyalanmışsa üstündeki 2FA anahtarları orada kalır ve geçerli kod üretir. TOTP anahtarı ancak **ilgili serviste 2FA yeniden kurulunca** geçersiz olur.

"Kayıp/çalındı" akışı bu yüzden o cihazdaki hesapları yapılacaklar listesi olarak gösterir: "GitHub: 2FA'yı sitede yenile → yeni QR'ı ekle → tamam". Liste, hesaplar yenilenene kadar açık kalır.

Ele geçirilen telefon da öbür cihazları çıkarabilir. Yukarıdaki kural gereği onlar en çok kilitlenir, yerel veriyi kaybetmez; kullanıcı kilidi açıp "Sakla" der, yeni kasa açar ve aynı yenileme listesini izler.

**Kalan risk:** hesap silme eşitlenen bir işlemdir. Sıradan silme 30 gün geri alınabilir, ama "Kalıcı sil" anahtarı her cihazdan kaldırır. Bu yüzden "Kalıcı sil" ve "Çıkar" her seferinde yeniden biyometri, cihaz parolası ya da PIN ister; yalnız kilidi açık telefonu kapan kişi ikisini de yapamaz. Cihaz parolasını da bilen ya da cihazın anahtarlarını kopyalayan kişi yapabilir; buna karşı güvence şifreli saklanan JSON yedeği ve servislerin kendi yedek kodlarıdır.

### 4.2 Kurtarma yolu

| Seçenek | Değerlendirme |
|---|---|
| Kurtarma yok | En yalın; iki cihaz birlikte kaybolursa her şey gider |
| Sunucuda parola ile korunan anahtar | Zayıf parola, sunucu sızıntısında denenebilir |
| **Rastgele kurtarma kodu** | Tahmin edilemez; saklama sorumluluğu kullanıcıda |

**Öneri: kurtarma kodu.** 160 bit, 32 karakterlik Base32, dörtlü gruplar ve 2 denetim karakteri. Eşitleme açılırken bir kez gösterilir, yazdırılabilir; devam etmek için rastgele iki grubu kullanıcı geri yazar. Atlanabilir, ama ayarlarda "kurtarma yok" uyarısı kalır.

Koddan HKDF ile üç değer türer: bulucu kimlik, bir X25519 ve bir Ed25519 özel anahtarı ([32 baytlık özel anahtar biçimi: RFC 8410](https://www.rfc-editor.org/rfc/rfc8410)). Kurtarma, günlükte sıradan bir cihaz gibi durur. Böylece anahtar yenilenince kod değişmeden çalışır ve cihazlar kodu saklamaz. Kod sızdıysa ayarlardan yenilenir: eski kurtarma kaydı çıkarılır, `VK` yenilenir.

| Durum | Sonuç |
|---|---|
| Telefon kayıp, eklenti duruyor | Telefonu çıkar, yenisini QR ile ekle |
| Eklentide PIN unutuldu | Yerel veri silinir; telefonla yeniden eşleş |
| Bütün cihazlar kayıp, kod var | Yeni cihazda kodu gir; kasa iner, eski cihazlar çıkarılır, yeni kod verilir |
| **Bütün cihazlar kayıp, kod yok** | **Kurtarılamaz; biz de açamayız.** Servislerin kendi yedek kodları ya da destek yolu kullanılır. Bu cümle eşitleme açılırken gösterilir |
| Sunucu verisi kayboldu | Her cihazda tam kopya var; biri yeni kasa açar, diğerleri yeniden eşleşir |

---

## 5. Çakışma

| Seçenek | Değerlendirme |
|---|---|
| Bütün kasada son yazan kazanır | İki cihazda ayrı hesap eklenirse biri **kaybolur**. Elendi |
| Her çakışmayı kullanıcıya sormak | Kayıp yok; ad değişikliği için yorucu |
| CRDT kütüphanesi | Doğru sonuç verir; küçük veri için yeni ve büyük bağımlılık |
| **Hesap ve alan bazında birleştirme** | Küçük, bağımlılıksız, sınanabilir |

**Öneri: sonuncusu.** Her hesabın rastgele UUID'si vardır. `issuer` ve `label` ayrı damga taşır. `otp` (anahtar, algoritma, hane, süre) **değişmez**; yeni anahtar yeni hesaptır.

**Damga (HLC):** `<ms, 12 hex>-<sayaç, 4 hex>-<deviceId>`, metin olarak karşılaştırılır. Yeni damga, cihazın kasada gördüğü en büyük damgadan hep büyüktür. Cihaz saati sunucunun `Date` başlığından 30 saniyeden çok saparsa uyarı çıkar; zaten TOTP kodları da yanlış olur.

| Durum | Kural |
|---|---|
| İki cihazda farklı alan değişti | İkisi de korunur |
| İki cihazda aynı alan değişti | Büyük damga kazanır |
| Silme ile düzenleme çakıştı | Silme, gördüğü son damgayı `seen` alanına yazar. Hesapta `seen`'den büyük damga varsa **hesap yaşar** |
| Silme geçerli | 30 gün "Son silinenler"de; geri alınabilir. Sonra ya da "Kalıcı sil" ile `otp` silinir, `purge` damgası taşıyan kısa silme kaydı kalır |
| Kalıcı silme, eski kopyası olan cihazla karşılaştı | Anahtar geri **gelmez**; o cihazdaki `otp` de silinir |
| Kalıcı silme, onu görmeden sonradan düzenleyen ya da geri alan cihazla karşılaştı | Hesap yaşar, **anahtar korunur** ve o cihazdan öbürlerine döner. Yeniden silinirse 30 gün baştan başlar |
| Aynı anahtar, aynı ad iki kez eklendi | İki kayıt da **saklanır, tek satır gösterilir**. Düzenleme ve silme ikisine birden uygulanır |
| Aynı anahtar, farklı ad | İki satır; "aynı hesap olabilir" ipucu |
| Aynı ad, farklı anahtar | İki satır, eklenme tarihiyle. Hiçbiri atılmaz |

Silme, yalnız daha eski damgalı eşzamanlı düzenlemeyi bastırabilir; 30 günlük çöp kutusu bunun güvencesidir.

Birleştirme, iki kasadaki kayıtların kimliğe göre birleşimidir:

```
issuer, label : büyük damgalı olan
restored      : büyük olan            (geri alma damgası)
purge         : büyük olan            (boş, her damgadan küçüktür)
del           : {ts: büyük olan, seen: büyük olan}
son           = max(issuer.ts, label.ts, restored)      (birleşmiş değerlerle)
yaşıyor       = del yok  ya da  son > del.seen
otp           : purge >= son ise boş, değilse iki taraftan boş olmayan
```

"Kalıcı sil" yalnız silinmiş hesapta yapılır: `purge`, o anki `son` değerini alır ve `otp` boşaltılır. `otp`'si boş kayıt düzenlenemez, geri alınamaz. Bu yüzden `son` damgası `purge`'ü aşan kaydı getiren cihazda anahtar hep vardır; yaşayan hesap anahtarsız kalmaz.

Bu formül üç cihazlı 20.000 rastgele senaryoda (düzenleme, silme, geri alma, kalıcı silme) denendi: birleştirme sırası sonucu değiştirmedi, kalıcı silinen anahtar geri gelmedi, yaşayan hiçbir hesap anahtarsız kalmadı. Kopyayı otomatik **silen** ilk kural aynı denemede 275 senaryoda sıraya bağlı sonuç verdi. Gösterimde gruplama bu yüzden seçildi.

---

## 6. Mobil teknoloji

| | **React Native + Expo** | Flutter | Kotlin Multiplatform | Ayrı Swift + Kotlin |
|---|---|---|---|---|
| Sürüm / alt sınır | [SDK 58; iOS 16.4+, Android 7+](https://docs.expo.dev/versions/latest/) | [3.50; iOS 15+, Android 24+](https://docs.flutter.dev/reference/supported-platforms) | [iOS ve Android kararlı](https://kotlinlang.org/docs/multiplatform/supported-platforms.html) | Platformun kendisi |
| Güvenli depolama | [`expo-secure-store`](https://docs.expo.dev/versions/latest/sdk/securestore/), Expo ekibinden | [`flutter_secure_storage`](https://pub.dev/packages/flutter_secure_storage), topluluk | Platform kodu yazılır | Doğrudan |
| QR okuma | [`expo-camera`](https://docs.expo.dev/versions/latest/sdk/camera/), Expo ekibinden | [`mobile_scanner`](https://pub.dev/packages/mobile_scanner), topluluk | Platform kodu yazılır | Doğrudan |
| Kriptografi | AES-GCM yerleşik; eğriler denetlenmiş JS kütüphanesi | [`cryptography`](https://pub.dev/packages/cryptography), platformu kullanır; son yayın 13 ay önce | Platform başına ayrı | En güçlü |
| Eklentiyle ortak kod | **Birleştirme, protokol ve TOTP aynı JS** | Yok, Dart'ta yeniden | Yok | Yok, iki kez yeniden |
| Bakım yükü | Yılda birkaç SDK yükseltmesi | Benzer, artı ikinci protokol uygulaması | Yüksek | En yüksek |

**Öneri: React Native + Expo.** Bu üründe en pahalı hata, telefon ile eklentinin aynı kasayı farklı birleştirmesi ya da farklı şifrelemesidir. Tek JavaScript çekirdeği bunu azaltır. Flutter'ın platform kriptografisi daha iyi, ama ikinci bir protokol uygulaması gerektirir.

Mobil notları: anahtar ekranlarında [ekran görüntüsü engeli](https://docs.expo.dev/versions/latest/sdk/screen-capture/); servis simgeleri uygulamaya gömülü, favicon isteği yok; analitik yok. Yeni kişisel Google Play hesabında yayından önce [en az 12 kişiyle 14 günlük kapalı test](https://support.google.com/googleplay/android-developer/answer/14151465) gerekir. Apple tarafında [şifreleme ihracat beyanı](https://developer.apple.com/help/app-store-connect/manage-app-information/overview-of-export-compliance) doldurulur.

---

## 7. Mevcut kullanıcıların geçişi

| Seçenek | Değerlendirme |
|---|---|
| Güncellemede herkesi yeni biçime taşımak | Eşitleme istemeyeni de riske atar |
| Dışa aktar / içe aktar | Diskte şifresiz dosya bırakır, elle iş |
| **Eşitleme açılınca yerinde taşımak** | Risk yalnız isteyende, eski kayıt yedek kalır |

**Öneri: üçüncüsü.** Eşitlemeyi açmayanın kaydı ve davranışı değişmez. §0.3 düzeltmeleri önce yayımlanmış olmalı.

1. Kullanıcı Ayarlar → "Eşitlemeyi aç" der; neyin sunucuya gideceği gösterilir, onay alınır.
2. PIN ile `local2fa_encrypted` ve `local2fa_pending` çözülür. **Biri çözülemezse geçiş durur, hiçbir şey yazılmaz.**
3. Her kayda UUID ve damga verilir; damganın zamanı `createdAt`, yoksa 0. Anahtardaki boşluklar atılır, büyük harfe çevrilir. Kod üretemeyen kayıt atılmaz, "denetle" işaretiyle taşınır.
4. Yeni biçim ayrı anahtara (`local2fa_vault2`) tek `storage.local.set` ile yazılır.
5. Geri okunur, çözülür; kayıt sayısı ve her anahtar eskisiyle karşılaştırılır. Uymazsa `local2fa_vault2` silinir, eski düzen sürer.
6. Uyuyorsa `local2fa_schema: 2` yazılır; eklenti artık yeni kaydı okur. Yarıda kesilen geçiş, bu işaret olmadığından baştan başlar.
7. Kurtarma kodu gösterilir, kasa sunucuda oluşturulur, telefon eşleşir.
8. Eski kayıt salt okunur yedek kalır; ilk başarılı eşitlemeden 30 gün sonra, PIN değişince ya da bu cihaza bir kalıcı silme ulaşınca silinir; yoksa kalıcı silinen anahtar yedekte kalırdı.

İki bilgisayarında da hesap olan kullanıcı ikisini aynı telefonla eşler; ortak hesaplar §5 gereği tek satır görünür. Eşitleme kapatılınca hesaplar cihazda kalır; son cihaz kapatırsa sunucudaki kasayı silmek önerilir. JSON yedeği (`version: 1`) iki biçimde de çalışmayı sürdürür.

---

## 8. Uygulama planı

### 8.1 Veri biçimi

Çözülmüş kasa (UTF-8 JSON; şifrelemeden önce 4 bayt uzunluk öneki ve sıfırlarla 4 KB'nin katına tamamlanır):

```json
{
  "v": 1,
  "accounts": {
    "<uuid>": {
      "otp": { "secret": "JBSWY3DPEHPK3PXP", "algorithm": "SHA1", "digits": 6, "period": 30 },
      "issuer": ["GitHub", "<damga>"],
      "label": ["ornek@example.com", "<damga>"],
      "restored": "<damga>",
      "createdAt": 1798750000000,
      "purge": null,
      "del": null
    }
  },
  "deviceNames": { "<deviceId>": ["Pixel", "<damga>"] }
}
```

`del` doluyken `{ "ts": "<damga>", "seen": "<damga>" }`. `purge` boşken `null`, kalıcı silmede damgadır; o zaman `otp` `null` olur. Yeni hesapta bütün damgalar aynıdır. `deviceNames` içinde büyük damga kazanır. Tanınmayan alanlar **korunur**; istemci bilmediği `v` için yazmaz, "uygulamayı güncelle" der.

Sunucudaki kasa:

```json
{
  "v": 1, "vaultId": "<16 bayt>", "epoch": 3, "rev": 42,
  "iv": "<12 bayt>", "ct": "<şifreli paket + 16 bayt etiket>",
  "wraps": { "<deviceId>": { "epk": "<32 bayt>", "iv": "<12 bayt>", "ct": "<VK>" } },
  "log": [ { "body": "<imzalanan baytlar>", "sig": "<64 bayt>" } ]
}
```

İkili alanlar base64url, dolgusuz.

- **Paket AAD'si:** `l2fa-vault-v1|vaultId|epoch|rev`; `rev` yazılacak yeni sürümdür.
- **Sarma:** tek kullanımlık X25519 çifti `x`; `K = HKDF(X25519(x, cihaz.encPub), salt=x.pub ‖ cihaz.encPub, info="l2fa-wrap-v1|vaultId|epoch|deviceId", 32)`; `VK`, AES-256-GCM ile şifrelenir, AAD `info` ile aynıdır.
- **Günlük gövdesi:** `{n, prev, type, device, epoch, vkCommit, lost, by, at}`.
  - `type`: `create`, `add`, `remove`.
  - `lost`: yalnız `remove`'da; "Kayıp/çalındı" seçildiyse doğru. Cihazı kilitler ve sordurur, **silme emri değildir** (§4.1).
  - `prev`: önceki gövdenin SHA-256'sı.
  - `device`: `{id, encPub, sigPub}`.
  - `vkCommit`: `HKDF(VK, info="l2fa-commit-vk|epoch", 32)`.
  - İmza `"l2fa-log-v1" ‖ gövde` üzerinedir ve baytlar olduğu gibi taşınır; JSON yeniden yazılmaz.
- **Doğrulama:** istemci bildiği son satırdan ilerler. `n` ardışık, `prev` doğru, `by` o anda etkin, imza geçerli olmalı. Açılan `VK`, `vkCommit` ile karşılaştırılır. İlk `create` satırını ilk cihaz kendi anahtarıyla imzalar; kurtarma kaydı `add` ile eklenir.
- Ed25519 doğrulaması iki platformda aynı sonucu vermeli; noble'da `zip215: false` kullanılır.

Eklentinin yerel kaydı, `local2fa_vault2`:

```json
{
  "v": 2,
  "kdf": { "salt": "<16 bayt>", "iter": 600000 },
  "lk": { "iv": "…", "ct": "<PIN anahtarıyla sarılmış LK>" },
  "state": { "iv": "…", "ct": "<LK ile: kasa, VK, cihaz özel anahtarları, rev, logHead, kirli>" },
  "encPub": "<cihazın X25519 açık anahtarı>"
}
```

PIN'in doğruluğu `lk`'nin çözülmesiyle anlaşılır; ayrı PIN özeti yazılmaz. Servis çalışanı yeni hesabı `encPub`'a aynı sarma yöntemiyle (`info="l2fa-pending-v1"`) şifreler; kuyruk PIN'siz çözülemez. Kuyruk, ancak kasa yazıldıktan sonra silinir.

### 8.2 Sunucu protokolü

HTTPS + JSON. Her istekte cihaz imzası: `Ed25519("l2fa-req-v1\n" + yöntem + "\n" + yol + "\n" + zaman + "\n" + SHA256(gövde))`; başlıklar `X-L2FA-Device`, `X-L2FA-Time`, `X-L2FA-Sig`. Saat farkı 5 dakikayı aşarsa `401 clock`; yanıttaki `Date` ile istemci bir kez düzeltip yineler. Tekrarlanan yazma isteği sürüm koşuluna takılır, tekrarlanan okuma yalnız şifreli veri döndürür.

| İstek | İş | Yanıt |
|---|---|---|
| `POST /v1/vaults` | Kasa oluşturur (`rev` 1, `create` satırı) | `201`, `409` |
| `GET /v1/vaults/{id}?rev=41&log=7` | Değişiklik varsa paket, kendi sargısı, 7'den sonraki günlük | `200`, `304`, `403` + `remove` satırı |
| `PUT /v1/vaults/{id}` + `If-Match: 41` | Paket ve varsa günlük satırı ile sargıları tek işlemde yazar | `200`, `412`, `413` |
| `DELETE /v1/vaults/{id}` | Kasayı siler | `204` |
| `PUT /v1/recovery/{recId}` | Bulucu kimliği kasaya bağlar | `204` |
| `GET /v1/recovery/{recId}` | `vaultId` döndürür; kasa yine kurtarma imzasıyla okunur | `200`, `404` |
| `PUT /v1/pairings/{p}/{adım}` | Eşleşme mesajı; her adım bir kez yazılır, ≤ 4 KB, toplam 5 dk sonra silinir | `201`, `409`, `410` |
| `GET /v1/pairings/{p}/{adım}` | Mesajı bekler (en çok 20 sn) | `200`, `204`, `410` |

- Eşleşme istekleri imzasızdır; `p` 128 bit rastgele ve mesajlar `s` ile doğrulanır.
- Sunucu günlük satırlarının imzasını ve yetkisini denetler; istemci buna **güvenmez**, kendisi de doğrular.
- `epoch` değişen yazmada her etkin cihaza sargı olduğunu sunucu denetler; eksikse reddeder.
- `412` gelince: indir, doğrula, birleştir, rastgele kısa bekleyip yeniden yaz (en çok 5 kez, sonra `kirli` kalır).
- Ağ hatası, `429` ve `5xx` çevrimdışı sayılır; yerel veri korunur.
- Sınırlar: paket 1 MB, kasa başına 20 cihaz, IP başına kasa ve eşleşme açmada hız sınırı.

### 8.3 İş sınırları ve önerilen kartlar

| Sıra | Kart | Yer | Kapsam |
|---|---|---|---|
| 1 | Eklenti veri kaybı düzeltmeleri | `popup/`, `service-worker.js` | §0.3. Bu belgenin onayını beklemeden açılabilir |
| 2 | Ortak çekirdek | `shared/` | Birleştirme, biçim, şifreleme, eşleşme hesabı; test vektörleri. Ekran ve ağ kodu yok. Derleme adımı gerektirmeyen ES modülü |
| 3 | Sunucu | `server/` | §8.2. **Hesap, alan adı ve canlıya çıkış sahibinde** |
| 4 | Eklenti eşitlemesi | kök dizin | Geçiş, eşitleme sekmesi, cihaz listesi, kurtarma |
| 5 | Mobil uygulama | `mobile/` | Kasa, kamera, kilit, eşitleme, cihaz listesi. 4 ile aynı anda yürüyebilir |
| 6 | Uçtan uca testler | `e2e/` | §8.4. Kodu yazandan başkası yazar |
| 7 | Yayın hazırlığı | belgeler, mağazalar | `PRIVACY.md`, `SECURITY.md`, `README.md` güncellemesi |

Kart 7 atlanamaz: `PRIVACY.md` bugün "sunucumuz yok, bulut eşitlemesi yok" diyor. Chrome Web Mağazası [gizlilik politikası, güvenli aktarım ve ürün içinde açık bilgilendirme ile onay](https://developer.chrome.com/docs/webstore/program-policies/user-data-faq) ister. Yayından önce şifreleme ve eşleşme koduna bağımsız güvenlik incelemesi önerilir.

### 8.4 Uçtan uca test senaryoları

Gerçek hesap kullanılmaz; yalnız örnek anahtarlar.

| # | Senaryo | Beklenen |
|---|---|---|
| 1 | Eklentide 3 hesap; telefon eşleşir | Telefonda 3 hesap, aynı anda aynı kodlar |
| 2 | Telefonda ekle, eklentiyi aç; sonra tersi | Hesap iki yönde de görünür |
| 3 | Kasa telefonda; boş eklenti katılır (`r=need`) | Uyarı ve ikinci onay çıkar, sonra liste gelir |
| 4 | QR 121. saniyede ya da ikinci kez okutulur | Reddedilir |
| 5 | QR'ı önce ikinci bir telefon okutur | Kasa gönderilmez; gerçek telefon "kullanılmış" der |
| 6 | Kod üç kez yanlış yazılır | Oturum iptal, sunucuda yeni cihaz yok |
| 7 | İki cihaz çevrimdışıyken ayrı hesap ekler | İkisi de korunur |
| 8 | Biri `issuer`, öbürü `label` değiştirir; sonra ikisi aynı alanı | İlkinde ikisi de korunur, ikincisinde büyük damga |
| 9 | Biri siler, öbürü çevrimdışı daha sonra düzenler | Hesap yaşar |
| 10 | Silinen hesap geri alınır; başka biri kalıcı silinir | İlki her yerde döner; ikincisinin `otp`'si eşitlenen hiçbir cihazda kalmaz |
| 11 | Aynı QR iki cihazda eklenir, sonra silinir | Tek satır görünür; silince geri gelmez |
| 12 | Aynı ad, farklı anahtar | İki satır |
| 13 | Telefon "kayıp" diye çıkarılır, sonra çevrimiçi olur | İsteği reddedilir, telefon kilitlenir; kilit açılınca "Sakla / Sil" sorar, "Sil" onaylanmadan kasa durur. Çıkaran cihazda yenileme listesi görünür |
| 14 | Çıkarılan cihazın eski `VK`'si ile yeni paket | Çözülemez |
| 15 | Sunucu imzasız ret döndürür | Hiçbir cihaz veri silmez |
| 16 | Kod ile kurtarma; eski kodla ikinci deneme | Kasa gelir, eski cihazlar çıkar; eski kod çalışmaz |
| 17 | Sunucu eski `rev`, bozuk paket ya da sahte `add` satırı sunar | Reddedilir, uyarı çıkar, yerel veri değişmez |
| 18 | İki cihaz aynı anda yazar | Biri `412` alır, birleştirir; kayıp yok |
| 19 | Sunucu depolaması ve trafiği taranır | Örnek anahtar, servis adı, e-posta ve cihaz adı bulunmaz |
| 20 | 1.0.0 verisiyle geçiş: 0, 1 ve 500 hesap, dolu kuyruk, küçük harfli ve bozuk anahtar | Sayı ve anahtarlar birebir; bozuk kayıt işaretli |
| 21 | Geçiş her adımda yarıda kesilir | Eski veri okunur, geçiş yeniden başlar |
| 22 | Eşitleme açıkken PIN değişir; yarıda kapatılır | Hesaplar durur, eski ya da yeni PIN'den biri çalışır |
| 23 | Eşitleme hiç açılmaz | Eşitleme sunucusuna hiç istek gitmez |
| 24 | Telefonda biyometri değişir | Boş kasa değil, yeniden eşleşme ekranı |
| 25 | Cihaz saati 10 dakika ileri | Uyarı çıkar, eşitleme çalışır, kayıp yok |
| 26 | Ortak test vektörleri Chrome, iOS ve Android'de | Aynı sonuç |
| 27 | Çalınan telefon (parolası da biliniyor), öbür bütün cihazları "Kayıp/çalındı" diye çıkarır | Hepsi kilitlenir, **hiçbirinde hesap silinmez**; kilit açılıp "Sakla" denince kodlar üretilir, yeni kasa açılabilir |
| 28 | Hesap kalıcı silinir; sonra eski kopyası olan çevrimdışı cihaz bağlanır | Anahtar geri gelmez, o cihazdan da silinir |
| 29 | Hesap kalıcı silinir; bunu görmeyen cihaz daha sonra düzenlemiştir | Hesap anahtarıyla her cihazda yaşar; yeniden silinince 30 gün çöp kutusunda kalır |
| 30 | Kilidi açık telefonda kimlik doğrulanmadan "Çıkar" ya da "Kalıcı sil" denenir | İkisi de yapılmaz, sunucuya yazma gitmez |

---

## Doğrulanamayanlar

- NIST SP 800-38D'nin metni okunamadı (§2.3).
- Chrome'un X25519 ve Ed25519 sürümleri Chrome'un kendi sayfasından değil, Igalia'dan alındı.
- Durable Objects'in ücretsiz katmanda nesne başına depolama sınırı resmî sayfada çelişkili (tabloda 10 GB, SSS'de 1 GB). 1 MB'lik kasayı etkilemez.
- Maliyet tablosu varsayılan kullanıma dayanan hesaptır, ölçüm değildir.
- Protokol kâğıt üstündedir; yalnız birleştirme kuralları ve tohumdan anahtar alma (Node.js'te) denendi. Hazır sayılmadan önce bağımsız inceleme gerekir.
