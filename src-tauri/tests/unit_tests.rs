use arch_audit_guardian_lib::audits::{
    parse_arch_audit_output, parse_journalctl_output, parse_lsblk_luks,
    parse_pacman_conf_siglevel, parse_ss_output, parse_sudoers_nopasswd,
    parse_systemd_analyze_output,
};
use arch_audit_guardian_lib::hardening::{
    generate_sysctl_conf, validate_port_and_proto, validate_sysctl_pair,
};
use arch_audit_guardian_lib::models::{AuditItem, AuditReport, IgnoreList, SystemMetrics};
use arch_audit_guardian_lib::persistence::{export_html_report, export_markdown_report};

#[test]
fn test_parse_ss_output() {
    let sample = "\
tcp   LISTEN 0      128    0.0.0.0:22       0.0.0.0:*    users:((\"sshd\",pid=512,fd=3))
tcp   LISTEN 0      128    127.0.0.1:5432   0.0.0.0:*    users:((\"postgres\",pid=900,fd=5))
udp   UNCONN 0      0      [::]:5353        [::]:*       users:((\"avahi-daemon\",pid=401,fd=12))
tcp   LISTEN 0      128    0.0.0.0:631      0.0.0.0:*
";
    let ports = parse_ss_output(sample);
    assert_eq!(ports.len(), 3);
    assert_eq!(ports[0].port, "22");
    assert_eq!(ports[0].protocol, "TCP");
    assert_eq!(ports[0].process, "sshd");
    assert_eq!(ports[0].pid.as_deref(), Some("512"));
    assert_eq!(ports[1].port, "5353");
    assert_eq!(ports[1].protocol, "UDP");
    assert_eq!(ports[2].port, "631");
    assert!(ports[2].process.contains("cupsd"));
}

#[test]
fn test_parse_arch_audit_output() {
    let clean = parse_arch_audit_output("", "");
    assert_eq!(clean.risk, "SAFE");
    assert_eq!(clean.status_key, "cve_clean");
    assert_eq!(clean.penalty, 0);

    let upgradable = parse_arch_audit_output("openssl\ncurl\n", "openssl\n");
    assert_eq!(upgradable.risk, "HIGH");
    assert_eq!(upgradable.status_key, "cve_upgradable");
    assert_eq!(upgradable.penalty, 5);

    let pending = parse_arch_audit_output("linux\n", "");
    assert_eq!(pending.risk, "MEDIUM");
    assert_eq!(pending.status_key, "cve_pending");
    assert_eq!(pending.penalty, 5);
}

#[test]
fn test_parse_journalctl_output() {
    let sample = "\
2026-11-30T08:12:33+0300 archbox sshd[1234]: Failed password for invalid user admin from 192.168.1.50 port 55122 ssh2
2026-11-30T08:14:01+0300 archbox sudo[1235]: erika : authentication failure ; TTY=pts/0
2026-11-30T08:15:00+0300 archbox systemd[1]: Started Session 1 of User erika.
";
    let events = parse_journalctl_output(sample);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].service, "SUDO");
    assert_eq!(events[0].timestamp, "08:14:01");
    assert_eq!(events[1].service, "SSHD");
}

#[test]
fn test_parse_systemd_analyze_output() {
    let sample = "\
UNIT                         EXPOSURE PREDICATE HAPPY
NetworkManager.service            7.8 EXPOSED   😐
nvidia-persistenced.service       9.5 UNSAFE    😨
sshd.service                      9.6 UNSAFE    😨
systemd-journald.service          4.7 OK        🙂
";
    let parsed = parse_systemd_analyze_output(sample);
    assert_eq!(parsed.len(), 4);
    // Non-hardware sshd.service should be sorted first
    assert_eq!(parsed[0].unit, "sshd.service");
    assert!(!parsed[0].is_system_hardware);
    let nvidia = parsed.iter().find(|s| s.unit == "nvidia-persistenced.service").unwrap();
    assert!(nvidia.is_system_hardware);
}

#[test]
fn test_parse_pacman_conf_siglevel() {
    assert!(parse_pacman_conf_siglevel(
        "[options]\nSigLevel = Required DatabaseOptional\n"
    ));
    assert!(!parse_pacman_conf_siglevel(
        "[options]\nSigLevel = Never\n"
    ));
}

#[test]
fn test_parse_sudoers_nopasswd() {
    let content = "# comment NOPASSWD\n%wheel ALL=(ALL:ALL) NOPASSWD: ALL\n";
    let hits = parse_sudoers_nopasswd(content, "/etc/sudoers");
    assert_eq!(hits.len(), 1);
    assert!(hits[0].contains("/etc/sudoers:2:"));
}

#[test]
fn test_parse_lsblk_luks() {
    assert!(parse_lsblk_luks("part crypto_LUKS\ncrypt ext4\n"));
    assert!(!parse_lsblk_luks("part ext4\npart vfat\n"));
}

#[test]
fn test_hardening_validations_and_conf() {
    assert!(validate_sysctl_pair("kernel.randomize_va_space", "2").is_ok());
    assert!(validate_sysctl_pair("kernel.unknown_key", "1").is_err());
    assert!(validate_sysctl_pair("kernel.dmesg_restrict", "99").is_err());

    assert!(validate_port_and_proto("8080", "TCP").is_ok());
    assert!(validate_port_and_proto("0", "tcp").is_err());
    assert!(validate_port_and_proto("8080", "icmp").is_err());
    assert!(validate_port_and_proto("70000", "udp").is_err());

    let conf = generate_sysctl_conf(&[("kernel.dmesg_restrict", "1"), ("kernel.kptr_restrict", "2")]);
    assert!(conf.contains("kernel.dmesg_restrict = 1"));
    assert!(conf.contains("kernel.kptr_restrict = 2"));
}

#[test]
fn test_export_reports() {
    let report = AuditReport {
        score: 92,
        score_delta: Some(4),
        metrics: SystemMetrics {
            hostname: "archbox".into(),
            kernel: "6.12.1-arch1-1".into(),
            uptime: "2h 10m".into(),
            memory_used_mb: 2048,
            memory_total_mb: 16384,
            total_packages: 950,
            active_firewall: "ufw".into(),
        },
        items: vec![AuditItem {
            id: "aslr".into(),
            category: "kernel".into(),
            title: "ASLR".into(),
            status: "Hardened (2)".into(),
            status_key: "hardened_val".into(),
            status_arg: Some("2".into()),
            risk: "SAFE".into(),
            penalty: 0,
            description: "ASLR enabled".into(),
            fix_command: None,
            fix_id: None,
        }],
        open_ports: vec![],
        suid_binaries: vec![],
        failed_logins: vec![],
        systemd_services: vec![],
        ignored: IgnoreList::default(),
        history: vec![],
        timer_enabled: false,
    };

    let md = export_markdown_report(&report);
    assert!(md.contains("# Arch-Audit-Guardian Security Report"));
    assert!(md.contains("92/100"));

    let html = export_html_report(&report);
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("archbox"));
}
