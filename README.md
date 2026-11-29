# 🛡️ Arch-Audit-Guardian

**Arch-Audit-Guardian** is a high-performance, modern desktop security auditing and system hardening suite built specifically for **Arch Linux** (and Arch-based distributions like CachyOS, EndeavourOS) using **Rust** and **Tauri v2**.

![Security Suite](logo.svg)

## ✨ Key Features

- **Real-Time Security Scoring (0–100):** Evaluates system posture across package CVEs, network sockets, kernel parameters, and privilege boundaries.
- **CVE & Upstream Patch Tracking (arch-audit):** Distinguishes between immediately upgradable security updates and upstream-pending CVEs.
- **Kernel Hardening Inspector (sysctl):** Audits critical kernel parameters (ASLR, dmesg_restrict, kptr_restrict, ip_forward) with one-click pkexec remediation.
- **Exposed Socket & Port Manager:** Lists processes bound to 0.0.0.0 or [::] with PID resolution, allowing instant UFW port blocking or process termination.
- **SUID / SGID Binary Auditor:** Scans system binary directories to flag unusual privileged binaries that could pose privilege escalation risks.
- **Failed Authentication Stream (journalctl):** Monitors the last 24 hours of failed sudo and sshd login attempts.
- **10-Language Localization:** Built-in support for English, Turkish, German, Russian, Portuguese, Spanish, French, Japanese, Korean, and Chinese.
- **Adaptive High-Refresh-Rate UI:** Automatically synchronizes UI animations and GPU compositing to the active display refresh rate (60Hz / 144Hz / 300Hz).

## 🛠️ Tech Stack

- **Backend:** Rust (Tauri v2, serde, native /proc & systemd integration)
- **Frontend:** React, TypeScript, Tailwind CSS v4, Lucide Icons

## 🚀 Installation & Development

### Prerequisites (Arch Linux)
```fish
sudo pacman -S --needed webkit2gtk-4.1 base-devel curl wget file openssl appmenu-gtk-module libappindicator-gtk3 librsvg rustup nodejs npm arch-audit
```

### Run in Development Mode
```fish
git clone [https://github.com/KULLANICI_ADIN/arch-audit-guardian.git](https://github.com/KULLANICI_ADIN/arch-audit-guardian.git)
cd arch-audit-guardian
npm install
npm run tauri dev
```

### Build Release Binary
```fish
npm run tauri build
```

## 📄 License
MIT License
