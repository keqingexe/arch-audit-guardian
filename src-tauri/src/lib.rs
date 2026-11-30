pub mod audits;
pub mod hardening;
pub mod models;
pub mod persistence;

use models::{AuditItem, AuditReport, HardeningProfile, IgnoreList, ScanHistoryEntry};
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    Manager,
};

fn build_audit_report() -> AuditReport {
    let ignored = persistence::load_ignore_list();
    let prev_history = persistence::load_history();

    let (
        installed_packages,
        open_ports_all,
        suid_all,
        failed_logins,
        systemd_services,
        arch_audit_item,
        firewall_item,
        ssh_item,
        shadow_item,
        luks_item,
        pacman_items,
        users_items,
        timer_enabled,
    ) = std::thread::scope(|s| {
        let t_pkgs = s.spawn(audits::get_installed_packages);
        let t_ports = s.spawn(audits::get_open_ports_detailed);
        let t_suid = s.spawn(audits::scan_suid_binaries);
        let t_logins = s.spawn(audits::scan_failed_logins);
        let t_systemd = s.spawn(audits::scan_systemd_security);
        let t_cve = s.spawn(audits::check_arch_audit);
        let t_fw = s.spawn(audits::check_firewall);
        let t_ssh = s.spawn(audits::check_ssh);
        let t_shadow = s.spawn(audits::check_shadow_perms);
        let t_luks = s.spawn(audits::check_luks_encryption);
        let t_pacman = s.spawn(audits::check_pacman_integrity);
        let t_users = s.spawn(audits::check_users_and_sudoers);
        let t_timer = s.spawn(persistence::get_timer_status);

        (
            t_pkgs.join().unwrap_or_default(),
            t_ports.join().unwrap_or_default(),
            t_suid.join().unwrap_or_default(),
            t_logins.join().unwrap_or_default(),
            t_systemd.join().unwrap_or_default(),
            t_cve.join().unwrap(),
            t_fw.join().unwrap(),
            t_ssh.join().unwrap(),
            t_shadow.join().unwrap(),
            t_luks.join().unwrap(),
            t_pacman.join().unwrap_or_default(),
            t_users.join().unwrap_or_default(),
            t_timer.join().unwrap_or(false),
        )
    });

    let metrics = audits::get_system_metrics(installed_packages.len());

    let open_ports: Vec<_> = open_ports_all
        .into_iter()
        .filter(|p| !ignored.ports.contains(&format!("{}:{}", p.protocol, p.port)))
        .collect();

    let unusual_suid_count = suid_all
        .iter()
        .filter(|s| s.is_unusual && !ignored.suid_paths.contains(&s.path))
        .count();

    let mut items = vec![
        arch_audit_item,
        firewall_item,
        ssh_item,
        shadow_item,
        luks_item,
        audits::check_sysctl(
            "aslr",
            "ASLR (Address Space Layout Randomization)",
            "/proc/sys/kernel/randomize_va_space",
            "2",
            15,
            "Full ASLR (2) mitigates buffer overflow memory exploits.",
            "kernel.randomize_va_space",
        ),
        audits::check_sysctl(
            "dmesg",
            "Restricted Kernel Logs (dmesg_restrict)",
            "/proc/sys/kernel/dmesg_restrict",
            "1",
            10,
            "Prevents unprivileged users from reading kernel memory pointers via dmesg.",
            "kernel.dmesg_restrict",
        ),
        audits::check_sysctl(
            "kptr",
            "Kernel Pointer Hiding (kptr_restrict)",
            "/proc/sys/kernel/kptr_restrict",
            "2",
            10,
            "Hides exposed kernel symbols in /proc/kallsyms.",
            "kernel.kptr_restrict",
        ),
        audits::check_sysctl(
            "ip_forward",
            "IPv4 Packet Forwarding",
            "/proc/sys/net/ipv4/ip_forward",
            "0",
            10,
            "Should remain disabled unless acting as a router or VPN gateway.",
            "net.ipv4.ip_forward",
        ),
        audits::check_sysctl(
            "unpriv_bpf",
            "Unprivileged eBPF Restriction",
            "/proc/sys/kernel/unprivileged_bpf_disabled",
            "1",
            8,
            "Restricts unprivileged eBPF syscalls to prevent kernel info leaks.",
            "kernel.unprivileged_bpf_disabled",
        ),
        audits::check_sysctl(
            "ptrace_scope",
            "Yama ptrace Scope",
            "/proc/sys/kernel/yama/ptrace_scope",
            "1",
            8,
            "Prevents arbitrary processes from inspecting memory of other user processes.",
            "kernel.yama.ptrace_scope",
        ),
        audits::check_sysctl(
            "rp_filter",
            "Reverse Path Filtering (rp_filter)",
            "/proc/sys/net/ipv4/conf/all/rp_filter",
            "1",
            6,
            "Drops spoofed packets with invalid source addresses.",
            "net.ipv4.conf.all.rp_filter",
        ),
        audits::check_sysctl(
            "tcp_syncookies",
            "TCP SYN Cookies",
            "/proc/sys/net/ipv4/tcp_syncookies",
            "1",
            6,
            "Mitigates TCP SYN flood denial-of-service attacks.",
            "net.ipv4.tcp_syncookies",
        ),
        audits::check_sysctl(
            "protected_symlinks",
            "Protected Symlinks",
            "/proc/sys/fs/protected_symlinks",
            "1",
            5,
            "Prevents symlink-following attacks in world-writable sticky directories.",
            "fs.protected_symlinks",
        ),
        audits::check_sysctl(
            "protected_hardlinks",
            "Protected Hardlinks",
            "/proc/sys/fs/protected_hardlinks",
            "1",
            5,
            "Prevents unauthorized hardlink creation to files not owned by the user.",
            "fs.protected_hardlinks",
        ),
    ];

    items.extend(pacman_items);
    items.extend(audits::check_boot_and_lsm(&installed_packages));
    items.extend(users_items);

    // Ignore expected hardware/desktop/GPU daemons (like nvidia-persistenced, gdm, NetworkManager)
    let unsafe_systemd_count = systemd_services
        .iter()
        .filter(|s| !s.is_system_hardware && s.exposure >= 9.0)
        .count();
    if unsafe_systemd_count > 0 {
        items.push(AuditItem {
            id: "systemd_security".into(),
            category: "system".into(),
            title: "Exposed Systemd Services".into(),
            status: format!("{} UNSAFE Services", unsafe_systemd_count),
            status_key: "unsafe_services".into(),
            status_arg: Some(unsafe_systemd_count.to_string()),
            risk: "MEDIUM".into(),
            penalty: (unsafe_systemd_count as i32).min(10),
            description: "Non-hardware systemd units with high exposure score (>= 9.0) lack sandboxing directives.".into(),
            fix_command: Some("systemd-analyze security <unit>".into()),
            fix_id: None,
        });
    } else if !systemd_services.is_empty() {
        items.push(AuditItem {
            id: "systemd_security".into(),
            category: "system".into(),
            title: "Systemd Service Sandboxing".into(),
            status: format!("{} Units Audited", systemd_services.len()),
            status_key: "units_audited".into(),
            status_arg: Some(systemd_services.len().to_string()),
            risk: "SAFE".into(),
            penalty: 0,
            description: "No non-hardware systemd units are rated at critical (>= 9.0) exposure.".into(),
            fix_command: None,
            fix_id: None,
        });
    }

    if unusual_suid_count > 0 {
        items.push(AuditItem {
            id: "suid_audit".into(),
            category: "system".into(),
            title: "Unusual SUID/SGID Binaries".into(),
            status: format!("{} Unusual Found", unusual_suid_count),
            status_key: "unusual_found".into(),
            status_arg: Some(unusual_suid_count.to_string()),
            risk: "MEDIUM".into(),
            penalty: (unusual_suid_count as i32 * 4).min(16),
            description: "Non-standard binaries with SUID/SGID bit set can pose privilege escalation risks.".into(),
            fix_command: None,
            fix_id: None,
        });
    } else {
        items.push(AuditItem {
            id: "suid_audit".into(),
            category: "system".into(),
            title: "SUID/SGID Binary Audit".into(),
            status: format!("Clean ({} Standard)", suid_all.len()),
            status_key: "suid_clean".into(),
            status_arg: Some(suid_all.len().to_string()),
            risk: "SAFE".into(),
            penalty: 0,
            description: "Only standard system binaries hold SUID/SGID privileges.".into(),
            fix_command: None,
            fix_id: None,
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
                status_key: "open_ports_count".into(),
                status_arg: Some(open_ports.len().to_string()),
                risk: "MEDIUM".into(),
                penalty,
                description: "Services bound to 0.0.0.0 or [::] are reachable from the local network.".into(),
                fix_command: None,
                fix_id: None,
            },
        );
    }

    let total_penalty: i32 = items
        .iter()
        .filter(|i| !ignored.audit_ids.contains(&i.id))
        .map(|i| i.penalty)
        .sum();
    let score = (100 - total_penalty).max(0);
    let score_delta = prev_history.last().map(|last| score - last.score);

    let high_count = items.iter().filter(|i| i.risk == "HIGH").count();
    let medium_count = items.iter().filter(|i| i.risk == "MEDIUM").count();
    let cve_status = items
        .iter()
        .find(|i| i.id == "cve_check")
        .map(|i| i.status.clone())
        .unwrap_or_else(|| "Unknown".into());

    let history = persistence::append_history(ScanHistoryEntry {
        timestamp: persistence::current_iso_timestamp(),
        score,
        high_count,
        medium_count,
        open_ports_count: open_ports.len(),
        cve_status,
    });

    AuditReport {
        score,
        score_delta,
        metrics,
        items,
        open_ports,
        suid_binaries: suid_all,
        failed_logins,
        systemd_services,
        ignored,
        history,
        timer_enabled,
    }
}

#[tauri::command]
async fn run_system_audit() -> Result<AuditReport, String> {
    tauri::async_runtime::spawn_blocking(build_audit_report)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn execute_fix_action(fix_id: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || hardening::execute_fix_action(&fix_id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn close_port(
    port: String,
    protocol: String,
    pid: Option<String>,
    mode: String,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        hardening::close_port_action(&port, &protocol, pid.as_deref(), &mode)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn get_hardening_profiles() -> Vec<HardeningProfile> {
    hardening::build_hardening_profiles()
}

#[tauri::command]
async fn apply_hardening_profile(profile_id: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        hardening::apply_hardening_profile_action(&profile_id)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn rollback_hardening_sysctl() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(hardening::rollback_sysctl_action)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn toggle_ignore(kind: String, value: String) -> Result<IgnoreList, String> {
    persistence::toggle_ignore_item(&kind, &value)
}

#[tauri::command]
fn export_report(report: AuditReport, format: String) -> Result<String, String> {
    match format.as_str() {
        "markdown" => Ok(persistence::export_markdown_report(&report)),
        "html" => Ok(persistence::export_html_report(&report)),
        "json" => serde_json::to_string_pretty(&report).map_err(|e| e.to_string()),
        _ => Err(format!("Unsupported format: {}", format)),
    }
}

#[tauri::command]
fn toggle_background_monitor(enable: bool, interval_hours: Option<u32>) -> Result<String, String> {
    if enable {
        persistence::install_systemd_user_timer(interval_hours.unwrap_or(6))
    } else {
        persistence::remove_systemd_user_timer()
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let show_item = MenuItem::with_id(app, "show", "Open Guardian", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &quit_item])?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("Arch-Audit-Guardian")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                    "quit" => {
                        app.exit(0);
                    }
                    _ => {}
                });

            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            let _ = tray_builder.build(app);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            run_system_audit,
            execute_fix_action,
            close_port,
            get_hardening_profiles,
            apply_hardening_profile,
            rollback_hardening_sysctl,
            toggle_ignore,
            export_report,
            toggle_background_monitor
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
