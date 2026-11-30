use crate::models::{
    AuditItem, FailedLoginEvent, PortInfo, SuidBinary, SystemMetrics, SystemdServiceScore,
};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

pub fn detect_active_firewall() -> Option<String> {
    for srv in ["ufw", "nftables", "firewalld"] {
        if let Ok(out) = Command::new("systemctl").args(["is-active", srv]).output()
            && String::from_utf8_lossy(&out.stdout).trim() == "active"
        {
            return Some(srv.to_string());
        }
    }
    None
}

pub fn get_installed_packages() -> Vec<String> {
    Command::new("pacman")
        .arg("-Qq")
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

pub fn get_system_metrics(total_packages: usize) -> SystemMetrics {
    let hostname = fs::read_to_string("/etc/hostname")
        .unwrap_or_else(|_| "arch-linux".into())
        .trim()
        .to_string();

    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_else(|_| "Unknown".into())
        .trim()
        .to_string();

    let uptime_secs: f64 = fs::read_to_string("/proc/uptime")
        .unwrap_or_else(|_| "0 0".into())
        .split_whitespace()
        .next()
        .unwrap_or("0")
        .parse()
        .unwrap_or(0.0);
    let hours = (uptime_secs as u64) / 3600;
    let mins = ((uptime_secs as u64) % 3600) / 60;
    let uptime = format!("{}h {}m", hours, mins);

    let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mut mem_total = 0;
    let mut mem_avail = 0;
    for line in meminfo.lines() {
        if line.starts_with("MemTotal:") {
            mem_total = line
                .split_whitespace()
                .nth(1)
                .unwrap_or("0")
                .parse::<u64>()
                .unwrap_or(0)
                / 1024;
        } else if line.starts_with("MemAvailable:") {
            mem_avail = line
                .split_whitespace()
                .nth(1)
                .unwrap_or("0")
                .parse::<u64>()
                .unwrap_or(0)
                / 1024;
        }
    }

    let active_firewall = detect_active_firewall().unwrap_or_else(|| "None".into());

    SystemMetrics {
        hostname,
        kernel,
        uptime,
        memory_used_mb: mem_total.saturating_sub(mem_avail),
        memory_total_mb: mem_total,
        total_packages,
        active_firewall,
    }
}

pub fn scan_suid_binaries() -> Vec<SuidBinary> {
    let standard_whitelist = [
        "sudo",
        "su",
        "passwd",
        "chfn",
        "chsh",
        "newgrp",
        "gpasswd",
        "mount",
        "umount",
        "pkexec",
        "fusermount",
        "fusermount3",
        "unix_chkpwd",
        "chage",
        "expiry",
        "write",
        "wall",
        "crontab",
        "at",
        "ssh-keysign",
        "polkit-agent-helper-1",
        "dbus-daemon-launch-helper",
        "Xorg.wrap",
        "bwrap",
        "chrome-sandbox",
        "nvidia-modprobe",
    ];

    let dirs = ["/usr/bin", "/usr/local/bin", "/usr/lib/polkit-1"];
    let mut results = Vec::new();

    for dir in dirs {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file()
                    && let Ok(meta) = fs::symlink_metadata(&path)
                {
                    let mode = meta.permissions().mode();
                    let is_suid = (mode & 0o4000) != 0;
                    let is_sgid = (mode & 0o2000) != 0;

                    if is_suid || is_sgid {
                        let file_name = path.file_name().unwrap_or_default().to_string_lossy();
                        let is_unusual = !standard_whitelist.contains(&file_name.as_ref());
                        let perm_type = match (is_suid, is_sgid) {
                            (true, true) => "SUID+SGID",
                            (true, false) => "SUID",
                            _ => "SGID",
                        };

                        results.push(SuidBinary {
                            path: path.to_string_lossy().to_string(),
                            perm_type: perm_type.to_string(),
                            mode: format!("{:o}", mode & 0o7777),
                            is_unusual,
                        });
                    }
                }
            }
        }
    }

    results.sort_by_key(|a| std::cmp::Reverse(a.is_unusual));
    results
}

pub fn parse_journalctl_output(stdout: &str) -> Vec<FailedLoginEvent> {
    let mut events = Vec::new();
    for line in stdout.lines().rev() {
        let lower = line.to_lowercase();
        let is_sudo_fail = lower.contains("sudo")
            && (lower.contains("authentication failure") || lower.contains("incorrect password"));
        let is_ssh_fail = lower.contains("sshd")
            && (lower.contains("failed password")
                || lower.contains("invalid user")
                || lower.contains("authentication failure"));

        if is_sudo_fail || is_ssh_fail {
            let parts: Vec<&str> = line.splitn(3, ' ').collect();
            if parts.len() == 3 {
                let time_raw = parts[0];
                let timestamp = if time_raw.len() >= 19 {
                    time_raw[11..19].to_string()
                } else {
                    time_raw.to_string()
                };
                let service = if is_sudo_fail { "SUDO" } else { "SSHD" };
                events.push(FailedLoginEvent {
                    timestamp,
                    service: service.to_string(),
                    message: parts[2].to_string(),
                });
            }
        }
        if events.len() >= 25 {
            break;
        }
    }
    events
}

pub fn scan_failed_logins() -> Vec<FailedLoginEvent> {
    // Use indexed -t identifier filter + -n 200 to avoid scanning the entire 24h journal
    let output = Command::new("journalctl")
        .args([
            "-S",
            "24 hours ago",
            "-t",
            "sshd",
            "-t",
            "sudo",
            "-n",
            "200",
            "--no-pager",
            "-o",
            "short-iso",
        ])
        .output();

    if let Ok(out) = output {
        parse_journalctl_output(&String::from_utf8_lossy(&out.stdout))
    } else {
        Vec::new()
    }
}

fn load_etc_services_map() -> HashMap<(String, String), String> {
    let mut map = HashMap::new();
    if let Ok(content) = fs::read_to_string("/etc/services") {
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 2
                && let Some((port, proto)) = parts[1].split_once('/')
            {
                map.entry((port.to_string(), proto.to_uppercase()))
                    .or_insert_with(|| parts[0].to_string());
            }
        }
    }
    map
}

pub fn resolve_port_service_name(port: &str, proto: &str, etc_services: &HashMap<(String, String), String>) -> String {
    let known = match (port, proto) {
        ("22", "TCP") => Some("sshd / SSH"),
        ("53", _) => Some("systemd-resolved / DNS"),
        ("67", "UDP") | ("68", "UDP") => Some("dhcpcd / DHCP"),
        ("80", "TCP") => Some("http / Web Server"),
        ("123", "UDP") => Some("chronyd / ntpd"),
        ("443", "TCP") => Some("https / Web Server"),
        ("445", "TCP") => Some("smbd / Samba"),
        ("631", _) => Some("cupsd / CUPS Printing"),
        ("3306", "TCP") => Some("mariadbd / MySQL"),
        ("5353", "UDP") => Some("avahi-daemon / mDNS"),
        ("5355", _) => Some("systemd-resolved / LLMNR"),
        ("5432", "TCP") => Some("postgres / PostgreSQL"),
        ("6379", "TCP") => Some("redis-server"),
        ("8080", "TCP") => Some("http-alt"),
        ("11434", "TCP") => Some("ollama"),
        ("51820", "UDP") => Some("wireguard"),
        _ => None,
    };

    if let Some(name) = known {
        return format!("{} (System)", name);
    }
    if let Some(svc) = etc_services.get(&(port.to_string(), proto.to_string())) {
        return format!("{} (System)", svc);
    }
    format!("System / Root (port {})", port)
}

pub fn parse_ss_output(stdout: &str) -> Vec<PortInfo> {
    let etc_services = load_etc_services_map();
    let mut list = Vec::new();
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 5 {
            let proto = parts[0].to_uppercase();
            let addr = parts[4];
            if addr.starts_with("0.0.0.0:") || addr.starts_with("[::]:") || addr.starts_with("*:") {
                let port = addr.rsplit(':').next().unwrap_or("").to_string();

                let process = if let Some(start) = line.find("((\"") {
                    line[start + 3..]
                        .split('"')
                        .next()
                        .unwrap_or("Unknown")
                        .to_string()
                } else {
                    resolve_port_service_name(&port, &proto, &etc_services)
                };

                let pid = if let Some(pid_idx) = line.find("pid=") {
                    let after = &line[pid_idx + 4..];
                    let num: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if num.is_empty() {
                        None
                    } else {
                        Some(num)
                    }
                } else {
                    None
                };

                if !list
                    .iter()
                    .any(|p: &PortInfo| p.port == port && p.protocol == proto)
                {
                    list.push(PortInfo {
                        protocol: proto,
                        port,
                        address: addr.to_string(),
                        process,
                        pid,
                    });
                }
            }
        }
    }
    list
}

pub fn get_open_ports_detailed() -> Vec<PortInfo> {
    let output = Command::new("ss").args(["-tulnpH"]).output();
    if let Ok(out) = output {
        parse_ss_output(&String::from_utf8_lossy(&out.stdout))
    } else {
        Vec::new()
    }
}

pub fn parse_arch_audit_output(all_str: &str, upg_str: &str) -> AuditItem {
    let all_trimmed = all_str.trim();
    let upg_trimmed = upg_str.trim();

    if !upg_trimmed.is_empty() {
        let upg_pkgs: Vec<&str> = upg_trimmed.lines().collect();
        let penalty = (upg_pkgs.len() as i32 * 5).min(30);
        AuditItem {
            id: "cve_check".into(),
            category: "packages".into(),
            title: "Upgradable CVE Packages".into(),
            status: format!("{} Updates Available", upg_pkgs.len()),
            status_key: "cve_upgradable".into(),
            status_arg: Some(upg_pkgs.len().to_string()),
            risk: "HIGH".into(),
            penalty,
            description: format!("Patched packages waiting update: {}", upg_pkgs.join(", ")),
            fix_command: Some("pkexec pacman -Syu --noconfirm".into()),
            fix_id: Some("pacman:update_system".into()),
        }
    } else if !all_trimmed.is_empty() {
        let all_pkgs: Vec<&str> = all_trimmed.lines().collect();
        AuditItem {
            id: "cve_check".into(),
            category: "packages".into(),
            title: "Upstream Pending CVEs".into(),
            status: format!("{} Awaiting Update", all_pkgs.len()),
            status_key: "cve_pending".into(),
            status_arg: Some(all_pkgs.len().to_string()),
            risk: "MEDIUM".into(),
            penalty: 5,
            description: format!(
                "No fix in Arch repos yet; awaiting upstream patch: {}",
                all_pkgs.join(", ")
            ),
            fix_command: None,
            fix_id: None,
        }
    } else {
        AuditItem {
            id: "cve_check".into(),
            category: "packages".into(),
            title: "CVE Vulnerabilities (arch-audit)".into(),
            status: "Clean (0 CVE)".into(),
            status_key: "cve_clean".into(),
            status_arg: None,
            risk: "SAFE".into(),
            penalty: 0,
            description: "All installed packages are patched against known CVEs.".into(),
            fix_command: None,
            fix_id: None,
        }
    }
}

pub fn check_arch_audit() -> AuditItem {
    let (all_vulns, upgradable_vulns) = std::thread::scope(|s| {
        let h1 = s.spawn(|| Command::new("arch-audit").arg("-q").output());
        let h2 = s.spawn(|| Command::new("arch-audit").args(["-u", "-q"]).output());
        (h1.join().ok(), h2.join().ok())
    });

    match (all_vulns, upgradable_vulns) {
        (Some(Ok(all_out)), Some(Ok(upg_out)))
            if all_out.status.success() || upg_out.status.success() =>
        {
            parse_arch_audit_output(
                &String::from_utf8_lossy(&all_out.stdout),
                &String::from_utf8_lossy(&upg_out.stdout),
            )
        }
        _ => AuditItem {
            id: "cve_check".into(),
            category: "packages".into(),
            title: "CVE Scanner (arch-audit)".into(),
            status: "Not Installed".into(),
            status_key: "not_installed".into(),
            status_arg: None,
            risk: "MEDIUM".into(),
            penalty: 10,
            description: "Install arch-audit to track Arch Security Tracker CVEs.".into(),
            fix_command: Some("sudo pacman -S arch-audit".into()),
            fix_id: None,
        },
    }
}

pub fn parse_pacman_conf_siglevel(conf: &str) -> bool {
    for line in conf.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("SigLevel") {
            let val = trimmed.split('=').nth(1).unwrap_or("").trim();
            if val.contains("Never") || val.contains("TrustAll") {
                return false;
            }
            if val.contains("Required") {
                return true;
            }
        }
    }
    false
}

fn find_pacnew_files(dir: &Path, depth: usize, out: &mut Vec<String>) {
    if depth > 3 || out.len() >= 20 {
        return;
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                find_pacnew_files(&path, depth + 1, out);
            } else if let Some(ext) = path.extension().and_then(|e| e.to_str())
                && (ext == "pacnew" || ext == "pacsave")
            {
                out.push(path.to_string_lossy().to_string());
            }
        }
    }
}

pub fn check_pacman_integrity() -> Vec<AuditItem> {
    let mut items = Vec::new();

    let conf = fs::read_to_string("/etc/pacman.conf").unwrap_or_default();
    if parse_pacman_conf_siglevel(&conf) {
        items.push(AuditItem {
            id: "pacman_siglevel".into(),
            category: "packages".into(),
            title: "Pacman Signature Verification".into(),
            status: "Enforced (Required)".into(),
            status_key: "enforced".into(),
            status_arg: None,
            risk: "SAFE".into(),
            penalty: 0,
            description: "Pacman requires valid PGP signatures for package installation.".into(),
            fix_command: None,
            fix_id: None,
        });
    } else {
        items.push(AuditItem {
            id: "pacman_siglevel".into(),
            category: "packages".into(),
            title: "Pacman Signature Verification".into(),
            status: "Weak / Unverified".into(),
            status_key: "weak".into(),
            status_arg: None,
            risk: "HIGH".into(),
            penalty: 15,
            description: "SigLevel in /etc/pacman.conf is not set to Required DatabaseOptional.".into(),
            fix_command: Some("sudoedit /etc/pacman.conf".into()),
            fix_id: None,
        });
    }

    let mut pacnew_files = Vec::new();
    find_pacnew_files(Path::new("/etc"), 0, &mut pacnew_files);
    if pacnew_files.is_empty() {
        items.push(AuditItem {
            id: "pacnew_check".into(),
            category: "packages".into(),
            title: "Pending .pacnew / .pacsave Configs".into(),
            status: "Clean (0 Pending)".into(),
            status_key: "clean_zero".into(),
            status_arg: None,
            risk: "SAFE".into(),
            penalty: 0,
            description: "No unmerged pacman configuration updates found in /etc.".into(),
            fix_command: None,
            fix_id: None,
        });
    } else {
        items.push(AuditItem {
            id: "pacnew_check".into(),
            category: "packages".into(),
            title: "Pending .pacnew / .pacsave Configs".into(),
            status: format!("{} Unmerged Files", pacnew_files.len()),
            status_key: "unmerged_files".into(),
            status_arg: Some(pacnew_files.len().to_string()),
            risk: "LOW".into(),
            penalty: (pacnew_files.len() as i32 * 2).min(8),
            description: format!(
                "Unmerged config files may leave outdated PAM/SSH/sudo defaults: {}",
                pacnew_files.join(", ")
            ),
            fix_command: Some("sudo DIFFPROG=diff pacdiff".into()),
            fix_id: None,
        });
    }

    items
}

pub fn check_sysctl(
    id: &str,
    title: &str,
    path: &str,
    expected: &str,
    penalty: i32,
    desc: &str,
    sysctl_key: &str,
) -> AuditItem {
    match fs::read_to_string(path) {
        Ok(val) => {
            let trimmed = val.trim();
            if trimmed == expected {
                AuditItem {
                    id: id.into(),
                    category: "kernel".into(),
                    title: title.into(),
                    status: format!("Hardened ({})", trimmed),
                    status_key: "hardened_val".into(),
                    status_arg: Some(trimmed.to_string()),
                    risk: "SAFE".into(),
                    penalty: 0,
                    description: desc.into(),
                    fix_command: None,
                    fix_id: None,
                }
            } else {
                AuditItem {
                    id: id.into(),
                    category: "kernel".into(),
                    title: title.into(),
                    status: format!("Weak (Value: {})", trimmed),
                    status_key: "weak_val".into(),
                    status_arg: Some(trimmed.to_string()),
                    risk: "MEDIUM".into(),
                    penalty,
                    description: desc.into(),
                    fix_command: Some(format!(
                        "pkexec sysctl -w {}={} (+ /etc/sysctl.d/99-arch-audit-guardian.conf)",
                        sysctl_key, expected
                    )),
                    fix_id: Some(format!("sysctl:{}={}", sysctl_key, expected)),
                }
            }
        }
        Err(_) => AuditItem {
            id: id.into(),
            category: "kernel".into(),
            title: title.into(),
            status: "Unsupported".into(),
            status_key: "unsupported".into(),
            status_arg: None,
            risk: "LOW".into(),
            penalty: 0,
            description: "Kernel parameter not exposed on this kernel build.".into(),
            fix_command: None,
            fix_id: None,
        },
    }
}

pub fn check_firewall() -> AuditItem {
    if let Some(srv) = detect_active_firewall() {
        return AuditItem {
            id: "firewall".into(),
            category: "network".into(),
            title: "Firewall Service".into(),
            status: format!("Active ({})", srv),
            status_key: "active_name".into(),
            status_arg: Some(srv),
            risk: "SAFE".into(),
            penalty: 0,
            description: "Incoming network connections are actively filtered.".into(),
            fix_command: None,
            fix_id: None,
        };
    }
    AuditItem {
        id: "firewall".into(),
        category: "network".into(),
        title: "Firewall Service".into(),
        status: "Inactive".into(),
        status_key: "inactive".into(),
        status_arg: None,
        risk: "HIGH".into(),
        penalty: 20,
        description: "No active firewall daemon (ufw/nftables/firewalld) detected.".into(),
        fix_command: Some("pkexec systemctl enable --now ufw".into()),
        fix_id: Some("firewall:enable_ufw".into()),
    }
}

pub fn check_ssh() -> AuditItem {
    if let Ok(out) = Command::new("systemctl").args(["is-active", "sshd"]).output()
        && String::from_utf8_lossy(&out.stdout).trim() == "active"
    {
        let conf = fs::read_to_string("/etc/ssh/sshd_config").unwrap_or_default();
        if conf.lines().any(|l| l.trim() == "PermitRootLogin yes") {
            return AuditItem {
                id: "ssh".into(),
                category: "system".into(),
                title: "SSH Daemon Configuration".into(),
                status: "Root Login Enabled!".into(),
                status_key: "ssh_root_enabled".into(),
                status_arg: None,
                risk: "HIGH".into(),
                penalty: 20,
                description: "Direct root login via SSH is enabled.".into(),
                fix_command: Some(
                    "pkexec sed -i 's/PermitRootLogin yes/PermitRootLogin no/' /etc/ssh/sshd_config"
                        .into(),
                ),
                fix_id: Some("ssh:disable_root_login".into()),
            };
        }
        return AuditItem {
            id: "ssh".into(),
            category: "system".into(),
            title: "SSH Daemon Configuration".into(),
            status: "Active (Hardened)".into(),
            status_key: "active_hardened".into(),
            status_arg: None,
            risk: "SAFE".into(),
            penalty: 0,
            description: "SSH daemon is active with root login disabled.".into(),
            fix_command: None,
            fix_id: None,
        };
    }
    AuditItem {
        id: "ssh".into(),
        category: "system".into(),
        title: "SSH Daemon Configuration".into(),
        status: "Stopped (Safe)".into(),
        status_key: "stopped_safe".into(),
        status_arg: None,
        risk: "SAFE".into(),
        penalty: 0,
        description: "SSH service is inactive; remote SSH access is closed.".into(),
        fix_command: None,
        fix_id: None,
    }
}

pub fn check_shadow_perms() -> AuditItem {
    if let Ok(meta) = fs::metadata("/etc/shadow") {
        let mode = meta.permissions().mode() & 0o777;
        if mode <= 0o640 {
            return AuditItem {
                id: "shadow".into(),
                category: "system".into(),
                title: "/etc/shadow Permissions".into(),
                status: format!("Secure ({:o})", mode),
                status_key: "secure_mode".into(),
                status_arg: Some(format!("{:o}", mode)),
                risk: "SAFE".into(),
                penalty: 0,
                description: "Password hash storage is restricted from unprivileged users.".into(),
                fix_command: None,
                fix_id: None,
            };
        } else {
            return AuditItem {
                id: "shadow".into(),
                category: "system".into(),
                title: "/etc/shadow Permissions".into(),
                status: format!("Permissive ({:o})", mode),
                status_key: "permissive_mode".into(),
                status_arg: Some(format!("{:o}", mode)),
                risk: "HIGH".into(),
                penalty: 25,
                description: "/etc/shadow has overly permissive read access!".into(),
                fix_command: Some("pkexec chmod 600 /etc/shadow".into()),
                fix_id: Some("shadow:chmod_600".into()),
            };
        }
    }
    AuditItem {
        id: "shadow".into(),
        category: "system".into(),
        title: "/etc/shadow Permissions".into(),
        status: "Protected".into(),
        status_key: "protected".into(),
        status_arg: None,
        risk: "SAFE".into(),
        penalty: 0,
        description: "Protected by root permissions.".into(),
        fix_command: None,
        fix_id: None,
    }
}

pub fn is_expected_privileged_unit(unit: &str) -> bool {
    let lower = unit.to_lowercase();
    let prefixes = [
        "nvidia-",
        "systemd-",
        "dbus",
        "polkit",
        "gdm",
        "sddm",
        "lightdm",
        "ly",
        "greetd",
        "networkmanager",
        "wpa_supplicant",
        "iwd",
        "bluetooth",
        "upower",
        "udisks2",
        "rtkit-daemon",
        "accounts-daemon",
        "power-profiles-daemon",
        "user@",
        "getty@",
        "serial-getty@",
        "colord",
        "modemmanager",
        "thermald",
        "irqbalance",
        "earlyoom",
        "libvirtd",
        "docker",
        "containerd",
        "alsa-",
        "pipewire",
        "wireplumber",
        "pulseaudio",
        "dirmngr@",
        "gpg-agent@",
        "keyboxd@",
        "emergency",
        "rescue",
        "lvm2-",
        "dm-",
        "mdadm",
        "smartd",
        "auditd",
        "intel_",
        "amd_",
        "cpupower",
        "tlp",
        "tuned",
        "proton",
        "tailscale",
        "mullvad",
        "wg-quick",
        "openvpn",
        "cups",
        "avahi",
        "fwupd",
        "bolt",
        "switcheroo",
        "pacman",
        "reflector",
        "snapper",
    ];
    prefixes.iter().any(|p| lower.starts_with(p))
}

pub fn parse_systemd_analyze_output(stdout: &str) -> Vec<SystemdServiceScore> {
    let mut services = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("UNIT") {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() >= 3 {
            let unit = parts[0].to_string();
            if let Ok(exposure) = parts[1].parse::<f64>() {
                let predicate = parts[2].to_string();
                let is_system_hardware = is_expected_privileged_unit(&unit);
                services.push(SystemdServiceScore {
                    unit,
                    exposure,
                    predicate,
                    is_system_hardware,
                });
            }
        }
    }
    // Sort non-hardware exposed units first, then by exposure descending
    services.sort_by(|a, b| {
        a.is_system_hardware
            .cmp(&b.is_system_hardware)
            .then_with(|| {
                b.exposure
                    .partial_cmp(&a.exposure)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    });
    services
}

pub fn scan_systemd_security() -> Vec<SystemdServiceScore> {
    // Only evaluate actually running services to avoid static/inactive/recovery units
    let running_out = Command::new("systemctl")
        .args(["list-units", "--type=service", "--state=running", "--no-legend", "--plain"])
        .output();

    let running_units: Vec<String> = match running_out {
        Ok(out) => String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.split_whitespace().next().map(|s| s.to_string()))
            .filter(|u| !u.is_empty())
            .collect(),
        Err(_) => Vec::new(),
    };

    if running_units.is_empty() {
        return Vec::new();
    }

    let mut args = vec!["security".to_string(), "--no-pager".to_string()];
    args.extend(running_units);

    let output = Command::new("systemd-analyze").args(&args).output();
    if let Ok(out) = output {
        parse_systemd_analyze_output(&String::from_utf8_lossy(&out.stdout))
    } else {
        Vec::new()
    }
}

pub fn check_boot_and_lsm(installed_packages: &[String]) -> Vec<AuditItem> {
    let mut items = Vec::new();

    let lsm = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    let active_lsms: Vec<&str> = lsm
        .trim()
        .split(',')
        .filter(|s| !s.is_empty() && *s != "capability" && *s != "yama")
        .collect();
    if active_lsms
        .iter()
        .any(|&s| s == "apparmor" || s == "selinux" || s == "landlock")
    {
        items.push(AuditItem {
            id: "lsm_check".into(),
            category: "kernel".into(),
            title: "Linux Security Modules (LSM)".into(),
            status: format!("Active ({})", active_lsms.join(", ")),
            status_key: "active_name".into(),
            status_arg: Some(active_lsms.join(", ")),
            risk: "SAFE".into(),
            penalty: 0,
            description: "Mandatory access control / sandboxing LSMs are active.".into(),
            fix_command: None,
            fix_id: None,
        });
    } else {
        items.push(AuditItem {
            id: "lsm_check".into(),
            category: "kernel".into(),
            title: "Linux Security Modules (LSM)".into(),
            status: "Minimal".into(),
            status_key: "minimal".into(),
            status_arg: None,
            risk: "LOW".into(),
            penalty: 4,
            description: "No AppArmor/SELinux/Landlock LSM detected in /sys/kernel/security/lsm.".into(),
            fix_command: None,
            fix_id: None,
        });
    }

    let has_ucode = installed_packages
        .iter()
        .any(|p| p == "amd-ucode" || p == "intel-ucode");

    if has_ucode {
        items.push(AuditItem {
            id: "microcode_check".into(),
            category: "system".into(),
            title: "CPU Microcode Updates".into(),
            status: "Installed".into(),
            status_key: "installed".into(),
            status_arg: None,
            risk: "SAFE".into(),
            penalty: 0,
            description: "CPU firmware security mitigations (amd-ucode/intel-ucode) are installed.".into(),
            fix_command: None,
            fix_id: None,
        });
    } else {
        items.push(AuditItem {
            id: "microcode_check".into(),
            category: "system".into(),
            title: "CPU Microcode Updates".into(),
            status: "Missing".into(),
            status_key: "missing".into(),
            status_arg: None,
            risk: "LOW".into(),
            penalty: 5,
            description: "Neither amd-ucode nor intel-ucode package is installed.".into(),
            fix_command: Some("sudo pacman -S amd-ucode # or intel-ucode".into()),
            fix_id: None,
        });
    }

    let mut sb_enabled = false;
    if let Ok(entries) = fs::read_dir("/sys/firmware/efi/efivars") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("SecureBoot-")
                && let Ok(bytes) = fs::read(entry.path())
                && bytes.len() >= 5
                && bytes[4] == 1
            {
                sb_enabled = true;
            }
        }
    }
    items.push(AuditItem {
        id: "secure_boot".into(),
        category: "system".into(),
        title: "UEFI Secure Boot".into(),
        status: if sb_enabled { "Enabled".into() } else { "Disabled".into() },
        status_key: if sb_enabled { "enabled".into() } else { "disabled".into() },
        status_arg: None,
        risk: if sb_enabled { "SAFE".into() } else { "LOW".into() },
        penalty: if sb_enabled { 0 } else { 3 },
        description: if sb_enabled {
            "UEFI Secure Boot is enforcing signed bootloaders/kernels.".into()
        } else {
            "Secure Boot is disabled or unavailable; consider sbctl on Arch Linux.".into()
        },
        fix_command: if sb_enabled { None } else { Some("sudo pacman -S sbctl".into()) },
        fix_id: None,
    });

    items
}

pub fn parse_sudoers_nopasswd(content: &str, source: &str) -> Vec<String> {
    let mut findings = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.contains("NOPASSWD") {
            findings.push(format!("{}:{}: {}", source, idx + 1, trimmed));
        }
    }
    findings
}

pub fn check_users_and_sudoers() -> Vec<AuditItem> {
    let mut items = Vec::new();

    let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let uid0_users: Vec<String> = passwd
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 3 && parts[2] == "0" && parts[0] != "root" {
                Some(parts[0].to_string())
            } else {
                None
            }
        })
        .collect();

    if uid0_users.is_empty() {
        items.push(AuditItem {
            id: "uid0_check".into(),
            category: "system".into(),
            title: "Root-Equivalent (UID 0) Accounts".into(),
            status: "Clean (Only root)".into(),
            status_key: "uid0_clean".into(),
            status_arg: None,
            risk: "SAFE".into(),
            penalty: 0,
            description: "No unauthorized accounts share UID 0 privileges.".into(),
            fix_command: None,
            fix_id: None,
        });
    } else {
        items.push(AuditItem {
            id: "uid0_check".into(),
            category: "system".into(),
            title: "Root-Equivalent (UID 0) Accounts".into(),
            status: format!("{} Extra UID 0!", uid0_users.len()),
            status_key: "uid0_extra".into(),
            status_arg: Some(uid0_users.len().to_string()),
            risk: "HIGH".into(),
            penalty: 20,
            description: format!("Non-root accounts with UID 0: {}", uid0_users.join(", ")),
            fix_command: None,
            fix_id: None,
        });
    }

    let mut nopasswd_hits = Vec::new();
    if let Ok(main_sudoers) = fs::read_to_string("/etc/sudoers") {
        nopasswd_hits.extend(parse_sudoers_nopasswd(&main_sudoers, "/etc/sudoers"));
    }
    if let Ok(entries) = fs::read_dir("/etc/sudoers.d") {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file()
                && let Ok(content) = fs::read_to_string(&path)
            {
                nopasswd_hits.extend(parse_sudoers_nopasswd(&content, &path.to_string_lossy()));
            }
        }
    }

    if !nopasswd_hits.is_empty() {
        items.push(AuditItem {
            id: "sudoers_nopasswd".into(),
            category: "system".into(),
            title: "Sudoers NOPASSWD Rules".into(),
            status: format!("{} Rules Found", nopasswd_hits.len()),
            status_key: "rules_found".into(),
            status_arg: Some(nopasswd_hits.len().to_string()),
            risk: "MEDIUM".into(),
            penalty: 8,
            description: format!("Passwordless sudo rules detected: {}", nopasswd_hits.join(" | ")),
            fix_command: Some("sudo visudo".into()),
            fix_id: None,
        });
    }

    items
}

pub fn parse_lsblk_luks(stdout: &str) -> bool {
    stdout
        .lines()
        .any(|line| line.to_lowercase().contains("crypt") || line.to_lowercase().contains("crypto_luks"))
}

pub fn check_luks_encryption() -> AuditItem {
    let out = Command::new("lsblk")
        .args(["-rn", "-o", "TYPE,FSTYPE"])
        .output();
    let encrypted = out
        .map(|o| parse_lsblk_luks(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or(false);

    if encrypted {
        AuditItem {
            id: "disk_encryption".into(),
            category: "system".into(),
            title: "Disk Encryption (LUKS)".into(),
            status: "Encrypted".into(),
            status_key: "encrypted".into(),
            status_arg: None,
            risk: "SAFE".into(),
            penalty: 0,
            description: "LUKS encrypted block device detected.".into(),
            fix_command: None,
            fix_id: None,
        }
    } else {
        AuditItem {
            id: "disk_encryption".into(),
            category: "system".into(),
            title: "Disk Encryption (LUKS)".into(),
            status: "Unencrypted".into(),
            status_key: "unencrypted".into(),
            status_arg: None,
            risk: "LOW".into(),
            penalty: 4,
            description: "No LUKS encrypted partition detected; physical disk theft exposes data.".into(),
            fix_command: None,
            fix_id: None,
        }
    }
}
