use serde::Serialize;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

#[derive(Serialize, Clone)]
pub struct AuditItem {
    id: String,
    category: String,
    title: String,
    status: String,
    risk: String,
    penalty: i32,
    description: String,
    fix_command: Option<String>,
}

#[derive(Serialize, Clone)]
pub struct PortInfo {
    protocol: String,
    port: String,
    address: String,
    process: String,
    pid: Option<String>,
}

#[derive(Serialize, Clone)]
pub struct SuidBinary {
    path: String,
    perm_type: String, // "SUID" veya "SGID"
    mode: String,
    is_unusual: bool,
}

#[derive(Serialize, Clone)]
pub struct FailedLoginEvent {
    timestamp: String,
    service: String,
    message: String,
}

#[derive(Serialize)]
pub struct SystemMetrics {
    hostname: String,
    kernel: String,
    uptime: String,
    memory_used_mb: u64,
    memory_total_mb: u64,
    total_packages: usize,
}

#[derive(Serialize)]
pub struct AuditReport {
    score: i32,
    metrics: SystemMetrics,
    items: Vec<AuditItem>,
    open_ports: Vec<PortInfo>,
    suid_binaries: Vec<SuidBinary>,
    failed_logins: Vec<FailedLoginEvent>,
}

fn get_system_metrics() -> SystemMetrics {
    let hostname = fs::read_to_string("/etc/hostname")
        .unwrap_or_else(|_| "arch-linux".into())
        .trim()
        .to_string();

    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_else(|_| "Bilinmiyor".into())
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
            mem_total = line.split_whitespace().nth(1).unwrap_or("0").parse::<u64>().unwrap_or(0) / 1024;
        } else if line.starts_with("MemAvailable:") {
            mem_avail = line.split_whitespace().nth(1).unwrap_or("0").parse::<u64>().unwrap_or(0) / 1024;
        }
    }

    let total_packages = Command::new("pacman")
        .arg("-Qq")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).lines().count())
        .unwrap_or(0);

    SystemMetrics {
        hostname,
        kernel,
        uptime,
        memory_used_mb: mem_total.saturating_sub(mem_avail),
        memory_total_mb: mem_total,
        total_packages,
    }
}

fn scan_suid_binaries() -> Vec<SuidBinary> {
    let standard_whitelist = [
        "sudo", "su", "passwd", "chfn", "chsh", "newgrp", "gpasswd", "mount", "umount",
        "pkexec", "fusermount", "fusermount3", "unix_chkpwd", "chage", "expiry", "write",
        "wall", "crontab", "at", "ssh-keysign", "polkit-agent-helper-1", "dbus-daemon-launch-helper",
        "Xorg.wrap", "bwrap", "chrome-sandbox", "nvidia-modprobe",
    ];

    let dirs = ["/usr/bin", "/usr/local/bin", "/usr/lib/polkit-1"];
    let mut results = Vec::new();

    for dir in dirs {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    if let Ok(meta) = fs::symlink_metadata(&path) {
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
    }

    // Olağandışı olanları en üste sırala
    results.sort_by(|a, b| b.is_unusual.cmp(&a.is_unusual));
    results
}

fn scan_failed_logins() -> Vec<FailedLoginEvent> {
    let output = Command::new("journalctl")
        .args(["-S", "24 hours ago", "--no-pager", "-o", "short-iso"])
        .output();

    let mut events = Vec::new();
    if let Ok(out) = output {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines().rev() {
            let lower = line.to_lowercase();
            let is_sudo_fail = lower.contains("sudo") && (lower.contains("authentication failure") || lower.contains("incorrect password"));
            let is_ssh_fail = lower.contains("sshd") && (lower.contains("failed password") || lower.contains("invalid user") || lower.contains("authentication failure"));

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
    }
    events
}

fn get_open_ports_detailed() -> Vec<PortInfo> {
    let output = Command::new("ss").args(["-tulnpH"]).output();
    let mut list = Vec::new();
    if let Ok(out) = output {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 5 {
                let proto = parts[0].to_uppercase();
                let addr = parts[4];
                if addr.starts_with("0.0.0.0:") || addr.starts_with("[::]:") || addr.starts_with("*:") {
                    let port = addr.rsplit(':').next().unwrap_or("").to_string();
                    let proc_raw = if parts.len() >= 7 { parts[6] } else { "" };

                    let process = if let Some(start) = proc_raw.find("((\"") {
                        proc_raw[start + 3..].split('"').next().unwrap_or("Unknown").to_string()
                    } else {
                        "System / Root".to_string()
                    };

                    let pid = if let Some(pid_idx) = proc_raw.find("pid=") {
                        let after = &proc_raw[pid_idx + 4..];
                        let num: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
                        if num.is_empty() { None } else { Some(num) }
                    } else {
                        None
                    };

                    if !list.iter().any(|p: &PortInfo| p.port == port && p.protocol == proto) {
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
    }
    list
}

fn check_arch_audit() -> AuditItem {
    let all_vulns = Command::new("arch-audit").arg("-q").output();
    let upgradable_vulns = Command::new("arch-audit").args(["-u", "-q"]).output();

    match (all_vulns, upgradable_vulns) {
        (Ok(all_out), Ok(upg_out)) => {
            let all_str = String::from_utf8_lossy(&all_out.stdout).trim().to_string();
            let upg_str = String::from_utf8_lossy(&upg_out.stdout).trim().to_string();

            if all_str.is_empty() {
                AuditItem {
                    id: "cve_check".into(),
                    category: "packages".into(),
                    title: "CVE Vulnerabilities (arch-audit)".into(),
                    status: "Clean (0 CVE)".into(),
                    risk: "SAFE".into(),
                    penalty: 0,
                    description: "All installed packages are patched against known CVEs.".into(),
                    fix_command: None,
                }
            } else if !upg_str.is_empty() {
                let upg_pkgs: Vec<&str> = upg_str.lines().collect();
                let penalty = (upg_pkgs.len() as i32 * 5).min(30);
                AuditItem {
                    id: "cve_check".into(),
                    category: "packages".into(),
                    title: "Upgradable CVE Packages".into(),
                    status: format!("{} Updates Available", upg_pkgs.len()),
                    risk: "HIGH".into(),
                    penalty,
                    description: format!("Patched packages waiting update: {}", upg_pkgs.join(", ")),
                    fix_command: Some("sudo pacman -Syu".into()),
                }
            } else {
                let all_pkgs: Vec<&str> = all_str.lines().collect();
                AuditItem {
                    id: "cve_check".into(),
                    category: "packages".into(),
                    title: "Upstream Pending CVEs".into(),
                    status: format!("{} Packages (Awaiting Patch)", all_pkgs.len()),
                    risk: "MEDIUM".into(),
                    penalty: 5,
                    description: format!("Tracked packages awaiting upstream fix: {}", all_pkgs.join(", ")),
                    fix_command: None,
                }
            }
        }
        _ => AuditItem {
            id: "cve_check".into(),
            category: "packages".into(),
            title: "CVE Scanner (arch-audit)".into(),
            status: "Not Installed".into(),
            risk: "MEDIUM".into(),
            penalty: 10,
            description: "Install arch-audit to track Arch Security Tracker CVEs.".into(),
            fix_command: Some("sudo pacman -S arch-audit".into()),
        },
    }
}

fn check_sysctl(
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
                    risk: "SAFE".into(),
                    penalty: 0,
                    description: desc.into(),
                    fix_command: None,
                }
            } else {
                AuditItem {
                    id: id.into(),
                    category: "kernel".into(),
                    title: title.into(),
                    status: format!("Weak (Value: {})", trimmed),
                    risk: "MEDIUM".into(),
                    penalty,
                    description: desc.into(),
                    fix_command: Some(format!("pkexec sysctl -w {}={}", sysctl_key, expected)),
                }
            }
        }
        Err(_) => AuditItem {
            id: id.into(),
            category: "kernel".into(),
            title: title.into(),
            status: "Unsupported".into(),
            risk: "LOW".into(),
            penalty: 0,
            description: "Kernel parameter not exposed on this kernel build.".into(),
            fix_command: None,
        },
    }
}

fn check_firewall() -> AuditItem {
    for srv in ["ufw", "nftables", "firewalld"] {
        if let Ok(out) = Command::new("systemctl").args(["is-active", srv]).output() {
            if String::from_utf8_lossy(&out.stdout).trim() == "active" {
                return AuditItem {
                    id: "firewall".into(),
                    category: "network".into(),
                    title: "Firewall Service".into(),
                    status: format!("Active ({})", srv),
                    risk: "SAFE".into(),
                    penalty: 0,
                    description: "Incoming network connections are actively filtered.".into(),
                    fix_command: None,
                };
            }
        }
    }
    AuditItem {
        id: "firewall".into(),
        category: "network".into(),
        title: "Firewall Service".into(),
        status: "Inactive".into(),
        risk: "HIGH".into(),
        penalty: 20,
        description: "No active firewall daemon (ufw/nftables) detected.".into(),
        fix_command: Some("pkexec systemctl enable --now ufw".into()),
    }
}

fn check_ssh() -> AuditItem {
    if let Ok(out) = Command::new("systemctl").args(["is-active", "sshd"]).output() {
        if String::from_utf8_lossy(&out.stdout).trim() == "active" {
            let conf = fs::read_to_string("/etc/ssh/sshd_config").unwrap_or_default();
            if conf.lines().any(|l| l.trim() == "PermitRootLogin yes") {
                return AuditItem {
                    id: "ssh".into(),
                    category: "system".into(),
                    title: "SSH Daemon Configuration".into(),
                    status: "Root Login Enabled!".into(),
                    risk: "HIGH".into(),
                    penalty: 20,
                    description: "Direct root login via SSH is enabled.".into(),
                    fix_command: Some("sudo sed -i 's/PermitRootLogin yes/PermitRootLogin no/' /etc/ssh/sshd_config".into()),
                };
            }
            return AuditItem {
                id: "ssh".into(),
                category: "system".into(),
                title: "SSH Daemon Configuration".into(),
                status: "Active (Hardened)".into(),
                risk: "SAFE".into(),
                penalty: 0,
                description: "SSH daemon is active with root login disabled.".into(),
                fix_command: None,
            };
        }
    }
    AuditItem {
        id: "ssh".into(),
        category: "system".into(),
        title: "SSH Daemon Configuration".into(),
        status: "Stopped (Safe)".into(),
        risk: "SAFE".into(),
        penalty: 0,
        description: "SSH service is inactive; remote SSH access is closed.".into(),
        fix_command: None,
    }
}

fn check_shadow_perms() -> AuditItem {
    if let Ok(meta) = fs::metadata("/etc/shadow") {
        let mode = meta.permissions().mode() & 0o777;
        if mode <= 0o640 {
            return AuditItem {
                id: "shadow".into(),
                category: "system".into(),
                title: "/etc/shadow Permissions".into(),
                status: format!("Secure ({:o})", mode),
                risk: "SAFE".into(),
                penalty: 0,
                description: "Password hash storage is restricted from unprivileged users.".into(),
                fix_command: None,
            };
        } else {
            return AuditItem {
                id: "shadow".into(),
                category: "system".into(),
                title: "/etc/shadow Permissions".into(),
                status: format!("Permissive ({:o})", mode),
                risk: "HIGH".into(),
                penalty: 25,
                description: "/etc/shadow has overly permissive read access!".into(),
                fix_command: Some("pkexec chmod 600 /etc/shadow".into()),
            };
        }
    }
    AuditItem {
        id: "shadow".into(),
        category: "system".into(),
        title: "/etc/shadow Permissions".into(),
        status: "Protected".into(),
        risk: "SAFE".into(),
        penalty: 0,
        description: "Protected by root permissions.".into(),
        fix_command: None,
    }
}

#[tauri::command]
fn run_system_audit() -> AuditReport {
    let metrics = get_system_metrics();
    let open_ports = get_open_ports_detailed();
    let suid_binaries = scan_suid_binaries();
    let failed_logins = scan_failed_logins();

    let unusual_suid_count = suid_binaries.iter().filter(|s| s.is_unusual).count();

    let mut items = vec![
        check_arch_audit(),
        check_firewall(),
        check_ssh(),
        check_shadow_perms(),
        check_sysctl(
            "aslr",
            "ASLR (Address Space Layout Randomization)",
            "/proc/sys/kernel/randomize_va_space",
            "2",
            15,
            "Full ASLR (2) mitigates buffer overflow memory exploits.",
            "kernel.randomize_va_space",
        ),
        check_sysctl(
            "dmesg",
            "Restricted Kernel Logs (dmesg_restrict)",
            "/proc/sys/kernel/dmesg_restrict",
            "1",
            10,
            "Prevents unprivileged users from reading kernel memory pointers via dmesg.",
            "kernel.dmesg_restrict",
        ),
        check_sysctl(
            "kptr",
            "Kernel Pointer Hiding (kptr_restrict)",
            "/proc/sys/kernel/kptr_restrict",
            "2",
            10,
            "Hides exposed kernel symbols in /proc/kallsyms.",
            "kernel.kptr_restrict",
        ),
        check_sysctl(
            "ip_forward",
            "IPv4 Packet Forwarding",
            "/proc/sys/net/ipv4/ip_forward",
            "0",
            10,
            "Should remain disabled unless acting as a router or VPN gateway.",
            "net.ipv4.ip_forward",
        ),
    ];

    if unusual_suid_count > 0 {
        items.push(AuditItem {
            id: "suid_audit".into(),
            category: "system".into(),
            title: "Unusual SUID/SGID Binaries".into(),
            status: format!("{} Unusual Found", unusual_suid_count),
            risk: "MEDIUM".into(),
            penalty: (unusual_suid_count as i32 * 4).min(16),
            description: "Non-standard binaries with SUID/SGID bit set can pose privilege escalation risks.".into(),
            fix_command: None,
        });
    } else {
        items.push(AuditItem {
            id: "suid_audit".into(),
            category: "system".into(),
            title: "SUID/SGID Binary Audit".into(),
            status: format!("Clean ({} Standard)", suid_binaries.len()),
            risk: "SAFE".into(),
            penalty: 0,
            description: "Only standard system binaries hold SUID/SGID privileges.".into(),
            fix_command: None,
        });
    }

    if !open_ports.is_empty() {
        let penalty = (open_ports.len() as i32 * 2).min(20);
        items.insert(
            2,
            AuditItem {
                id: "open_ports".into(),
                category: "network".into(),
                title: "Exposed Listening Sockets".into(),
                status: format!("{} Open Ports", open_ports.len()),
                risk: "MEDIUM".into(),
                penalty,
                description: "Services bound to 0.0.0.0 or [::] are reachable from the local network.".into(),
                fix_command: None,
            },
        );
    }

    let total_penalty: i32 = items.iter().map(|i| i.penalty).sum();
    let score = (100 - total_penalty).max(0);

    AuditReport {
        score,
        metrics,
        items,
        open_ports,
        suid_binaries,
        failed_logins,
    }
}

#[tauri::command]
fn execute_fix(command: String) -> Result<String, String> {
    let parts: Vec<&str> = command.split_whitespace().collect();
    if parts.is_empty() {
        return Err("Empty command".into());
    }
    let output = Command::new(parts[0])
        .args(&parts[1..])
        .output()
        .map_err(|e| e.to_string())?;

    if output.status.success() {
        Ok("Applied successfully.".into())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).to_string())
    }
}

#[tauri::command]
fn close_port(port: String, protocol: String, pid: Option<String>, mode: String) -> Result<String, String> {
    if !port.chars().all(|c| c.is_ascii_digit()) {
        return Err("Invalid port".into());
    }

    if mode == "kill" {
        if let Some(p) = pid {
            if !p.chars().all(|c| c.is_ascii_digit()) {
                return Err("Invalid PID".into());
            }
            if let Ok(out) = Command::new("kill").args(["-9", &p]).output() {
                if out.status.success() {
                    return Ok(format!("Process (PID: {}) terminated.", p));
                }
            }
            let root_kill = Command::new("pkexec")
                .args(["kill", "-9", &p])
                .output()
                .map_err(|e| e.to_string())?;
            if root_kill.status.success() {
                return Ok(format!("Process (PID: {}) terminated with root privileges.", p));
            } else {
                return Err(String::from_utf8_lossy(&root_kill.stderr).to_string());
            }
        } else {
            return Err("Hidden PID; use UFW Block instead.".into());
        }
    } else {
        let proto_clean = protocol.to_lowercase();
        let rule = format!("{}/{}", port, proto_clean);
        let out = Command::new("pkexec")
            .args(["ufw", "deny", &rule])
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(format!("Port {} blocked via UFW.", rule))
        } else {
            Err(String::from_utf8_lossy(&out.stderr).to_string())
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![run_system_audit, execute_fix, close_port])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}