<div align="center">
  <img src="logo.svg" alt="Arch-Audit-Guardian Logo" width="110" height="110" />
  <h1>🛡️ Arch-Audit-Guardian</h1>
  <p><strong>Arch Linux için Modern, Yüksek Performanslı Güvenlik Denetimi ve Sistem Sıkılaştırma Paketi</strong></p>
  <p>
    <a href="README.md"><strong>🇬🇧 English</strong></a> • 
    <a href="README.tr.md"><strong>🇹🇷 Türkçe</strong></a>
  </p>
</div>

---

## 📖 Genel Bakış

**Arch-Audit-Guardian**, **Arch Linux** ve Arch tabanlı dağıtımlar (**CachyOS**, **EndeavourOS**, **Garuda Linux** vb.) için özel olarak geliştirilmiş bir masaüstü güvenlik denetimi, zafiyet takibi ve sistem sıkılaştırma (hardening) uygulamasıdır. **Rust (Tauri v2)** arka ucu ve **React + TypeScript + Tailwind CSS** arayüzü ile tamamen yerel olarak çalışır ve sisteminizin güvenlik durumunu saniyeler içinde analiz eder.

## ✨ Temel Özellikler

- **Gerçek Zamanlı Güvenlik Puanı (0–100):** Paket CVE zafiyetleri, dışa açık ağ soketleri, çekirdek (kernel) parametreleri ve dosya izinlerine göre dinamik bir güvenlik endeksi hesaplar.
- **CVE ve Yama Takibi (`arch-audit`):** Hemen güncellenebilen güvenlik yamalarını (`arch-audit -u`) ve henüz üst kaynak (upstream) yaması bekleyen paketleri birbirinden ayırır.
- **Kernel Sıkılaştırma Denetçisi (`sysctl`):** Kritik Linux çekirdek parametrelerini (`ASLR`, `dmesg_restrict`, `kptr_restrict`, `ip_forward`) denetler ve `pkexec` üzerinden tek tıkla güvenli hale getirir.
- **Açık Ağ Soketi ve Port Yöneticisi:** `0.0.0.0` veya `[::]` arayüzlerini dinleyen servisleri ve süreç PID bilgilerini listeler; doğrudan `ufw` ile portu engellemenize veya süreci sonlandırmanıza olanak tanır.
- **SUID / SGID Yetki Denetimi:** Sistem dizinlerindeki (`/usr/bin`, `/usr/local/bin`) SUID/SGID bitine sahip ikili dosyaları tarar ve yetki yükseltme riski taşıyabilecek olağandışı dosyaları işaretler.
- **Başarısız Giriş İzleyicisi (`journalctl`):** Son 24 saatteki başarısız `sudo` ve `sshd` kimlik doğrulama denemelerini canlı olarak listeler.
- **10 Dilde Çoklu Dil Desteği:** **Türkçe, İngilizce, Almanca, Rusça, Portekizce, İspanyolca, Fransızca, Japonca, Korece ve Çince** dilleri arasında anında geçiş.
- **Yüksek Yenileme Hızına Uyumlu Arayüz:** Monitör yenileme hızını (60Hz / 144Hz / 300Hz) otomatik algılayarak GPU hızlandırmalı geçişleri senkronize eder.
- **JSON Rapor Dışa Aktarımı:** Tüm denetim sonuçlarını arşivleme veya inceleme amacıyla yapılandırılmış JSON formatında dışa aktarır.

## 🏗️ Mimari Yapı

| Katman | Teknoloji | Görev |
| :--- | :--- | :--- |
| **Backend Çekirdeği** | Rust, Tauri v2, `serde` | `arch-audit`, `ss`, `sysctl`, `journalctl`, dosya izin kontrolleri ve `pkexec` yetki yükseltme işlemlerini yürütür. |
| **Frontend Arayüzü** | React 19, TypeScript, Tailwind CSS v4 | Gerçek zamanlı güvenlik göstergelerini, filtrelenebilir bulgu kartlarını, soket tablolarını ve çoklu dil durumunu yönetir. |
| **Sistem Entegrasyonu** | Polkit (`pkexec`), Systemd, UFW | Çekirdek parametrelerini veya güvenlik duvarı kurallarını değiştirmeden önce güvenli kimlik doğrulaması ister. |

## 🚀 Kurulum ve Geliştirme

### 1. Sistem Gereksinimleri (Arch Linux)
```fish
sudo pacman -S --needed webkit2gtk-4.1 base-devel curl wget file openssl appmenu-gtk-module libappindicator-gtk3 librsvg rustup nodejs npm arch-audit polkit
```

### 2. Depoyu Klonlama ve Geliştirme Modunda Çalıştırma
```fish
git clone [https://github.com/erikaitsumiexe/arch-audit-guardian.git](https://github.com/erikaitsumiexe/arch-audit-guardian.git)
cd arch-audit-guardian
npm install
npm run tauri dev
```

### 3. Yerel Arch Paketi Oluşturma (`PKGBUILD`)
```fish
makepkg -si
```

## 🔒 Güvenlik ve Gizlilik

- **%100 Yerel Çalışma:** Hiçbir telemetri, analiz veya sistem verisi cihazınızdan dışarı gönderilmez.
- **En Az Yetki Prensibi:** Salt okunur taramalar standart kullanıcı yetkisiyle çalışır; yönetici yetkisi (`pkexec`) yalnızca siz **Uygula** veya **Portu Engelle** butonlarına tıkladığınızda istenir.

## 📄 Lisans

**GNU Genel Kamu Lisansı v3.0 (GPL-3.0)** altında dağıtılmaktadır.
