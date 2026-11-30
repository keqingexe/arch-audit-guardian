<div align="center">
  <img src="logo.svg" alt="Arch-Audit-Guardian Logo" width="110" height="110" />
  <h1>🛡️ Arch-Audit-Guardian</h1>
  <p><strong>Modern, High-Performance Security Auditing & System Hardening Suite for Arch Linux</strong></p>
  <p>
    <a href="README.md"><strong>🇬🇧 English</strong></a> • 
    <a href="README.tr.md"><strong>🇹🇷 Türkçe</strong></a>
  </p>
</div>

---

## 📖 Overview

**Arch-Audit-Guardian** is a desktop security auditing, vulnerability tracking, and system hardening application built specifically for **Arch Linux** and Arch-based distributions (such as **CachyOS**, **EndeavourOS**, and **Garuda Linux**). Powered by a **Rust (Tauri v2)** backend and a **React + TypeScript + Tailwind CSS** frontend, it performs real-time local telemetry and security posture analysis without cloud dependencies.

## ✨ Key Features

- **Real-Time Security Posture Score (0–100):** Dynamically calculates an overall security index based on package vulnerabilities, exposed network services, kernel parameters, and file permissions.
- **CVE & Upstream Patch Tracking (`arch-audit`):** Separates immediately upgradable security patches (`arch-audit -u`) from upstream-pending CVEs so you know what requires immediate action.
- **Kernel Hardening Inspector (`sysctl`):** Audits critical Linux kernel parameters (`kernel.randomize_va_space` / ASLR, `kernel.dmesg_restrict`, `kernel.kptr_restrict`, `net.ipv4.ip_forward`) and provides one-click remediation via `pkexec`.
- **Exposed Network Socket & Port Manager:** Scans active sockets listening on `0.0.0.0` or `[::]`, resolves the owning process name and PID, and lets you block the port via `ufw` or terminate the process directly.
- **SUID / SGID Privilege Auditor:** Scans binary directories (`/usr/bin`, `/usr/local/bin`) for SUID/SGID executables and highlights non-standard binaries that may introduce privilege escalation risks.
- **Failed Authentication Monitor (`journalctl`):** Streams the last 24 hours of failed `sudo` and `sshd` authentication attempts for rapid brute-force or unauthorized access detection.
- **10-Language Localization:** Instant UI switching across **English, Turkish, German, Russian, Portuguese, Spanish, French, Japanese, Korean, and Chinese**.
- **High-Refresh-Rate Adaptive UI:** Automatically detects display refresh rate (60Hz / 144Hz / 300Hz) and synchronizes GPU-accelerated UI transitions.
- **JSON Audit Export:** Export full system audit snapshots in structured JSON format for documentation or incident response.

## 🏗️ Architecture

| Layer | Technology | Responsibility |
| :--- | :--- | :--- |
| **Backend Core** | Rust, Tauri v2, `serde` | Executes `arch-audit`, `ss`, `sysctl`, `journalctl`, filesystem permission checks, and `pkexec` privilege elevation. |
| **Frontend UI** | React 19, TypeScript, Tailwind CSS v4 | Renders real-time security gauges, filterable audit cards, socket tables, and multi-language state. |
| **System Integration** | Polkit (`pkexec`), Systemd, UFW | Safely requests user authentication before modifying kernel parameters or firewall rules. |

## 🚀 Installation & Development

### 1. System Prerequisites (Arch Linux)
```fish
sudo pacman -S --needed webkit2gtk-4.1 base-devel curl wget file openssl appmenu-gtk-module libappindicator-gtk3 librsvg rustup nodejs npm arch-audit polkit
```

### 2. Clone & Run in Development Mode
```fish
git clone [https://github.com/erikaitsumiexe/arch-audit-guardian.git](https://github.com/erikaitsumiexe/arch-audit-guardian.git)
cd arch-audit-guardian
npm install
npm run tauri dev
```

### 3. Build Native Package (`PKGBUILD`)
```fish
makepkg -si
```

## 🔒 Security & Privacy

- **100% Local Execution:** No telemetry, analytics, or system data ever leaves your machine.
- **Least Privilege Design:** Read-only scans run under your standard user account; elevated privileges (`pkexec`) are only requested when you explicitly click **Apply** or **Block Port**.

## 📄 License

Distributed under the **GNU General Public License v3.0 (GPL-3.0)**.
