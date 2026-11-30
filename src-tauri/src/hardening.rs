use crate::audits::detect_active_firewall;
use crate::models::{HardeningProfile, SysctlSetting};
use std::fs;
use std::process::Command;

pub const SYSCTL_CONF_PATH: &str = "/etc/sysctl.d/99-arch-audit-guardian.conf";

pub const ALLOWED_SYSCTL_KEYS: &[(&str, &str, &str)] = &[
    (
        "kernel.randomize_va_space",
        "/proc/sys/kernel/randomize_va_space",
        "Full ASLR (2) mitigates buffer overflow memory exploits.",
    ),
    (
        "kernel.dmesg_restrict",
        "/proc/sys/kernel/dmesg_restrict",
        "Prevents unprivileged users from reading kernel logs.",
    ),
    (
        "kernel.kptr_restrict",
        "/proc/sys/kernel/kptr_restrict",
        "Hides exposed kernel symbols in /proc/kallsyms.",
    ),
    (
        "net.ipv4.ip_forward",
        "/proc/sys/net/ipv4/ip_forward",
        "Disables IPv4 packet forwarding unless acting as a router/VPN.",
    ),
    (
        "kernel.unprivileged_bpf_disabled",
        "/proc/sys/kernel/unprivileged_bpf_disabled",
        "Restricts eBPF JIT/syscalls to privileged users.",
    ),
    (
        "kernel.yama.ptrace_scope",
        "/proc/sys/kernel/yama/ptrace_scope",
        "Restricts ptrace process inspection to parent-child processes.",
    ),
    (
        "net.ipv4.conf.all.rp_filter",
        "/proc/sys/net/ipv4/conf/all/rp_filter",
        "Enables strict reverse path filtering against IP spoofing.",
    ),
    (
        "net.ipv4.tcp_syncookies",
        "/proc/sys/net/ipv4/tcp_syncookies",
        "Protects against TCP SYN flood denial-of-service attacks.",
    ),
    (
        "fs.protected_symlinks",
        "/proc/sys/fs/protected_symlinks",
        "Prevents symlink-following attacks in world-writable sticky dirs.",
    ),
    (
        "fs.protected_hardlinks",
        "/proc/sys/fs/protected_hardlinks",
        "Prevents unauthorized hardlink creation to files not owned by user.",
    ),
];

pub fn validate_sysctl_pair(key: &str, val: &str) -> Result<(), String> {
    if !ALLOWED_SYSCTL_KEYS.iter().any(|(k, _, _)| *k == key) {
        return Err(format!("Sysctl key '{}' is not in allowlist.", key));
    }
    if !matches!(val, "0" | "1" | "2") {
        return Err(format!("Sysctl value '{}' is not allowed.", val));
    }
    Ok(())
}

pub fn generate_sysctl_conf(entries: &[(&str, &str)]) -> String {
    let mut out = String::from("# Managed by Arch-Audit-Guardian\n");
    for (k, v) in entries {
        out.push_str(&format!("{} = {}\n", k, v));
    }
    out
}

fn read_existing_sysctl_conf() -> Vec<(String, String)> {
    let content = fs::read_to_string(SYSCTL_CONF_PATH).unwrap_or_default();
    let mut pairs = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if validate_sysctl_pair(&key, &val).is_ok() {
                pairs.push((key, val));
            }
        }
    }
    pairs
}

fn write_persistent_sysctl(updates: &[(&str, &str)]) -> Result<String, String> {
    for (k, v) in updates {
        validate_sysctl_pair(k, v)?;
    }

    let mut merged = read_existing_sysctl_conf();
    for (k, v) in updates {
        if let Some(existing) = merged.iter_mut().find(|(ek, _)| ek == k) {
            existing.1 = (*v).to_string();
        } else {
            merged.push(((*k).to_string(), (*v).to_string()));
        }
    }

    let refs: Vec<(&str, &str)> = merged
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let conf_body = generate_sysctl_conf(&refs);

    // Write via pkexec tee and apply sysctl --system
    let mut cmd_str = format!(
        "printf '%s' '{}' > {} && sysctl --system >/dev/null",
        conf_body.replace('\'', "'\\''"),
        SYSCTL_CONF_PATH
    );
    // Also apply individual keys immediately so non-system-reloaded overrides take effect
    for (k, v) in updates {
        cmd_str.push_str(&format!(" && sysctl -w {}={}", k, v));
    }

    let out = Command::new("pkexec")
        .args(["sh", "-c", &cmd_str])
        .output()
        .map_err(|e| e.to_string())?;

    if out.status.success() {
        Ok(format!(
            "Applied and persisted {} sysctl parameter(s) to {}.",
            updates.len(),
            SYSCTL_CONF_PATH
        ))
    } else {
        Err(String::from_utf8_lossy(&out.stderr).to_string())
    }
}

pub fn execute_fix_action(fix_id: &str) -> Result<String, String> {
    if let Some(rest) = fix_id.strip_prefix("sysctl:") {
        let (key, val) = rest
            .split_once('=')
            .ok_or_else(|| "Invalid sysctl fix format".to_string())?;
        return write_persistent_sysctl(&[(key, val)]);
    }

    match fix_id {
        "firewall:enable_ufw" => {
            let out = Command::new("pkexec")
                .args(["systemctl", "enable", "--now", "ufw"])
                .output()
                .map_err(|e| e.to_string())?;
            if out.status.success() {
                Ok("UFW firewall enabled and started.".into())
            } else {
                Err(String::from_utf8_lossy(&out.stderr).to_string())
            }
        }
        "ssh:disable_root_login" => {
            let out = Command::new("pkexec")
                .args([
                    "sh",
                    "-c",
                    "sed -i 's/^\\s*PermitRootLogin\\s\\+yes/PermitRootLogin no/' /etc/ssh/sshd_config && systemctl reload sshd",
                ])
                .output()
                .map_err(|e| e.to_string())?;
            if out.status.success() {
                Ok("Disabled SSH root login and reloaded sshd.".into())
            } else {
                Err(String::from_utf8_lossy(&out.stderr).to_string())
            }
        }
        "shadow:chmod_600" => {
            let out = Command::new("pkexec")
                .args(["chmod", "600", "/etc/shadow"])
                .output()
                .map_err(|e| e.to_string())?;
            if out.status.success() {
                Ok("/etc/shadow permissions restricted to 600.".into())
            } else {
                Err(String::from_utf8_lossy(&out.stderr).to_string())
            }
        }
        "pacman:update_system" => {
            let out = Command::new("pkexec")
                .args(["pacman", "-Syu", "--noconfirm"])
                .output()
                .map_err(|e| e.to_string())?;
            if out.status.success() {
                Ok("System packages updated via pacman -Syu.".into())
            } else {
                Err(String::from_utf8_lossy(&out.stderr).to_string())
            }
        }
        _ => Err(format!("Unsupported or unallowlisted fix_id: {}", fix_id)),
    }
}

pub fn validate_port_and_proto(port: &str, protocol: &str) -> Result<(u16, String), String> {
    let port_num: u16 = port
        .parse()
        .map_err(|_| "Invalid port number".to_string())?;
    if port_num == 0 {
        return Err("Port 0 cannot be blocked".into());
    }
    let proto_clean = protocol.trim().to_lowercase();
    if proto_clean != "tcp" && proto_clean != "udp" {
        return Err(format!("Unsupported protocol: {}", protocol));
    }
    Ok((port_num, proto_clean))
}

pub fn close_port_action(
    port: &str,
    protocol: &str,
    pid: Option<&str>,
    mode: &str,
) -> Result<String, String> {
    let (port_num, proto_clean) = validate_port_and_proto(port, protocol)?;

    if mode == "kill" {
        if let Some(p) = pid {
            if !p.chars().all(|c| c.is_ascii_digit()) || p.is_empty() {
                return Err("Invalid PID".into());
            }
            if let Ok(out) = Command::new("kill").args(["-9", p]).output()
                && out.status.success() {
                    return Ok(format!("Process (PID: {}) terminated.", p));
                }
            let root_kill = Command::new("pkexec")
                .args(["kill", "-9", p])
                .output()
                .map_err(|e| e.to_string())?;
            if root_kill.status.success() {
                Ok(format!(
                    "Process (PID: {}) terminated with root privileges.",
                    p
                ))
            } else {
                Err(String::from_utf8_lossy(&root_kill.stderr).to_string())
            }
        } else {
            Err("Hidden PID; use Firewall Block instead.".into())
        }
    } else {
        let fw = detect_active_firewall().unwrap_or_else(|| "ufw".into());
        match fw.as_str() {
            "firewalld" => {
                let rule = format!("rule family=ipv4 port port={} protocol={} reject", port_num, proto_clean);
                let out = Command::new("pkexec")
                    .args(["firewall-cmd", "--permanent", "--add-rich-rule", &rule])
                    .output()
                    .map_err(|e| e.to_string())?;
                if out.status.success() {
                    let _ = Command::new("pkexec").args(["firewall-cmd", "--reload"]).output();
                    Ok(format!("Port {}/{} blocked via firewalld.", port_num, proto_clean))
                } else {
                    Err(String::from_utf8_lossy(&out.stderr).to_string())
                }
            }
            "nftables" => {
                let cmd = format!(
                    "nft add rule inet filter input {} dport {} drop",
                    proto_clean, port_num
                );
                let out = Command::new("pkexec")
                    .args(["sh", "-c", &cmd])
                    .output()
                    .map_err(|e| e.to_string())?;
                if out.status.success() {
                    Ok(format!("Port {}/{} dropped via nftables.", port_num, proto_clean))
                } else {
                    Err(String::from_utf8_lossy(&out.stderr).to_string())
                }
            }
            _ => {
                let rule = format!("{}/{}", port_num, proto_clean);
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
    }
}

fn profile_pairs(profile_id: &str) -> Result<Vec<(&'static str, &'static str)>, String> {
    match profile_id {
        "desktop" => Ok(vec![
            ("kernel.randomize_va_space", "2"),
            ("kernel.dmesg_restrict", "1"),
            ("kernel.kptr_restrict", "2"),
            ("net.ipv4.ip_forward", "0"),
            ("net.ipv4.tcp_syncookies", "1"),
            ("fs.protected_symlinks", "1"),
            ("fs.protected_hardlinks", "1"),
        ]),
        "developer" => Ok(vec![
            ("kernel.randomize_va_space", "2"),
            ("kernel.dmesg_restrict", "1"),
            ("kernel.kptr_restrict", "1"),
            ("kernel.yama.ptrace_scope", "0"),
            ("kernel.unprivileged_bpf_disabled", "0"),
            ("net.ipv4.tcp_syncookies", "1"),
            ("fs.protected_symlinks", "1"),
            ("fs.protected_hardlinks", "1"),
        ]),
        "paranoid" => Ok(vec![
            ("kernel.randomize_va_space", "2"),
            ("kernel.dmesg_restrict", "1"),
            ("kernel.kptr_restrict", "2"),
            ("net.ipv4.ip_forward", "0"),
            ("kernel.unprivileged_bpf_disabled", "1"),
            ("kernel.yama.ptrace_scope", "1"),
            ("net.ipv4.conf.all.rp_filter", "1"),
            ("net.ipv4.tcp_syncookies", "1"),
            ("fs.protected_symlinks", "1"),
            ("fs.protected_hardlinks", "1"),
        ]),
        _ => Err(format!("Unknown hardening profile: {}", profile_id)),
    }
}

fn read_sysctl_current(key: &str) -> String {
    if let Some((_, proc_path, _)) = ALLOWED_SYSCTL_KEYS.iter().find(|(k, _, _)| *k == key) {
        fs::read_to_string(proc_path)
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "N/A".into())
    } else {
        "N/A".into()
    }
}

fn sysctl_desc(key: &str) -> String {
    ALLOWED_SYSCTL_KEYS
        .iter()
        .find(|(k, _, _)| *k == key)
        .map(|(_, _, d)| (*d).to_string())
        .unwrap_or_default()
}

pub fn build_hardening_profiles() -> Vec<HardeningProfile> {
    let defs = [
        (
            "desktop",
            "Balanced Desktop",
            "Recommended hardening for daily Arch Linux workstations without breaking containers or dev tools.",
        ),
        (
            "developer",
            "Developer Workstation",
            "Keeps ptrace/eBPF flexible for debuggers and profilers while enforcing memory and filesystem protections.",
        ),
        (
            "paranoid",
            "Paranoid Server",
            "Maximum kernel and network hardening across all 10 sysctl parameters.",
        ),
    ];

    defs.iter()
        .map(|(id, name, desc)| {
            let pairs = profile_pairs(id).unwrap_or_default();
            let settings = pairs
                .into_iter()
                .map(|(k, v)| SysctlSetting {
                    key: k.to_string(),
                    target_value: v.to_string(),
                    current_value: read_sysctl_current(k),
                    description: sysctl_desc(k),
                })
                .collect();
            HardeningProfile {
                id: (*id).to_string(),
                name: (*name).to_string(),
                description: (*desc).to_string(),
                settings,
            }
        })
        .collect()
}

pub fn apply_hardening_profile_action(profile_id: &str) -> Result<String, String> {
    let pairs = profile_pairs(profile_id)?;
    write_persistent_sysctl(&pairs)
}

pub fn rollback_sysctl_action() -> Result<String, String> {
    let cmd = format!(
        "rm -f {} && sysctl --system >/dev/null",
        SYSCTL_CONF_PATH
    );
    let out = Command::new("pkexec")
        .args(["sh", "-c", &cmd])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(format!(
            "Removed {} and reloaded default system sysctl configuration.",
            SYSCTL_CONF_PATH
        ))
    } else {
        Err(String::from_utf8_lossy(&out.stderr).to_string())
    }
}
