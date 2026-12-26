# Wisp

Windows için küçük bir WireGuard istemcisi. Resmî WireGuard uygulamasını veya CLI araçlarını kullanmaz; standart bir WireGuard `.conf` dosyasını okuyup tüneli uygulamanın içinde çalıştırır.

<p align="center">
  <img src="docs/screenshot.png" alt="Wisp screenshot" width="360" />
</p>

> Durum: kişisel/deneysel bir proje. Üretim kullanımı için güvenlik denetimi yapılmadı.

[Türkçe] | [English](README.md)

## Wisp neden doğdu?

Proton VPN'e WireGuard ile bağlanmaya çalışırken tuhaf bir sorunla karşılaştım: el sıkışma tamamlanıyor ama internet gelmiyordu. Anahtarlar, DNS ve MTU doğruydu. Loglar, bağlantının ilk el sıkışmadan hemen sonra kesildiğini gösterdi. Büyük ihtimalle internet sağlayıcım trafiği WireGuard olarak tanıyıp engelliyordu.

Çözüm basit çıktı: 443 portuna bağlanmak ve el sıkışmadan hemen önce aynı porttan birkaç rastgele paket göndermek. Ama bunu resmî WireGuard programında yapmak için config'e PowerShell komutu gömmek ve registry'den script izni açmak gerekiyordu. Port sabit kaldığı için bağlantı tutmazsa elle değiştirmek de gerekiyordu.

Wisp bu yöntemi tek bir uygulamada topluyor. Config'ini seçip **Bağlan**'a basıyorsun. Rastgele paketleri kendisi gönderiyor, tutmazsa yeni portla tekrar deniyor ve ancak gerçekten veri geldiğinde "Bağlandı" diyor.

## Ne yapar?

- Standart WireGuard `.conf` dosyalarını okur (`[Interface]` / `[Peer]`).
- Endpoint IP'sini çözer ve endpoint için `/32` rota ekler.
- El sıkışmadan önce aynı UDP soketinden 5 rastgele junk paket gönderir (60-400 bayt, 100 ms aralık).
- El sıkışma + tünel içi DNS doğrulaması başarılı olana kadar port/yerel port kombinasyonlarını dener.
- Başarıyı "handshake oldu" olarak değil, "tünelden gerçek DNS cevabı geldi" olarak kabul eder.
- Trafiği `0.0.0.0/1` + `128.0.0.0/1` ile tünelden geçirir (full tunnel).
- Windows WFP ile temel kill switch uygular (dinamik oturum; kalıcı filtre bırakmaz).
- Bağlantı koparsa otomatik yeniden dener (backoff ile).
- Sistem tepsisine küçülür ve bağlantı durumunu gösterir.
- **Video mode** (tek anahtar): portları dener ve en düşük gecikmeliyi seçer, UDP/Wintun bekleme yolunu düşük gecikmeli hale getirir, MTU fallback uygular.
- **Ayarlar çekmecesi**: MTU override, indirme/yükleme sayaçları, son el sıkışma ve seçili server port.

## Güvenlik / gizlilik notları

- `PreUp/PostUp/PreDown/PostDown` gibi hook alanları **çalıştırılmaz**; yok sayılır.
- Özel anahtarlar loglara, hata mesajlarına veya arayüze yazılmaz.
- "Korumalı kopya kaydet" seçeneği config'i Windows DPAPI ile yerelde korur.
- Uygulama rota/DNS/ağ durumu değiştirdiği için **Yönetici** yetkisi ister.
- Gerçek config dosyalarını (`*.conf`) depoya koymayın. `.gitignore` zaten engeller.

## Gereksinimler

- Windows 10/11 x64
- Yönetici yetkisi
- WireGuard `.conf` dosyası
- [Wintun](https://www.wintun.net/) sürücü DLL'i (`wintun.dll`)

## Çalıştırma

Taşınabilir klasör düzeni:

```text
wisp.exe
wintun.dll
```

`wintun.dll`, `wisp.exe` ile aynı klasörde olmalıdır. Uygulama DLL'i çalışma zamanında indirmez.

1. `wisp.exe`'yi aç (UAC yönetici izni ister).
2. `.conf` dosyanı seç.
3. İstersen "Korumalı kopya kaydet"i aç.
4. **Bağlan**'a bas.

CLI (doğrulama/debug):

```powershell
.\wisp.exe validate --config .\ornek.conf
.\wisp.exe connect --config .\ornek.conf
```

## Derleme

Rust (stable) gerekir.

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
cargo build --release --locked
```

Derleme `resources/wintun/wintun.dll` dosyasını kullanır ve çıktı binary'sinin yanına kopyalar.

## Proje yapısı

```text
src/
  main.rs         # giriş noktası
  cli.rs          # CLI / GUI ayrımı
  gui.rs          # egui arayüz + tray
  config.rs       # .conf ayrıştırma ve doğrulama
  tunnel.rs       # tünel yaşam döngüsü, reconnect, deneme akışı
  handshake.rs    # junk paket + handshake + DNS proof
  net.rs          # UDP/endpoint yardımcıları
  win_net.rs      # Wintun, route, DNS, MTU
  wfp.rs          # Windows Filtering Platform kill switch
  secure_store.rs # DPAPI korumalı config saklama
  journal.rs      # çökme sonrası temizlik kaydı
resources/
  wintun/         # wintun.dll + lisans
```

## Sınırlamalar

- Yalnızca Windows 10/11 x64.
- Full tunnel odaklıdır; split tunnel config'leri reddedilir.
- Varsayılan deneme port sırası: `443, 88, 1224, 4500, 500, 51820`.
- Kill switch dinamik WFP oturumudur: kalıcı kural bırakmaz, ama beklenmedik çökmelerde ağ kurtarma gerekebilir (uygulama journal ile temizlemeye çalışır).
- Bu proje WireGuard protokolünü yeniden uygulamaz; `boringtun` kullanır.

## Teşekkür / lisanslar

- WireGuard, Jason A. Donenfeld tarafından geliştirilmiştir. "WireGuard" tescilli bir markadır.
- [BoringTun](https://github.com/cloudflare/boringtun) (Cloudflare) WireGuard protokol implementasyonu olarak kullanılır.
- [Wintun](https://www.wintun.net/) (WireGuard Project) TUN sürücüsü olarak kullanılır. Bkz. `resources/wintun/LICENSE.txt`.

Bu depoya henüz kaynak kod lisansı eklenmedi. Yayınlamadan/dağıtmadan önce bir lisans seçin.
